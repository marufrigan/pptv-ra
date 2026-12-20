#!/usr/bin/env python3
"""Single-host CometBFT testnet for PPTV-RA experiments.

Each validator is a separate CometBFT process with its own PPTV-RA ABCI application process.
Optional wide-area emulation inserts a delay/bandwidth proxy on every peer link. The same layout
runs across hosts by replacing 127.0.0.1 with host addresses in the generated config.

Example:
  python3 scripts/testnet.py --nodes 4 --mode sharded --banks 8 --txs 400 --rate 40 --seconds 60 --out results/run1
  python3 scripts/testnet.py --nodes 7 --behaviour 6:lazy --fault-bank 7 --fault-every 5 ...
  python3 scripts/testnet.py --nodes 4 --equivocate 3 ...      # second process signing with node3's key
"""
import argparse, base64, json, os, re, shutil, signal, subprocess, sys, time, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "target", "release")
CMT = os.environ.get("COMETBFT", shutil.which("cometbft") or "/tmp/cometbft")


def rpc(port, method, params=None, timeout=10):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}", data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())["result"]


def abci_query(port, path):
    try:
        res = rpc(port, "abci_query", {"path": path})["response"]
        if res.get("code", 0) != 0:
            return None
        return json.loads(base64.b64decode(res["value"]))
    except Exception:
        return None


def set_toml(text, section, key, value):
    """Set key = value inside [section] (top level if section is None)."""
    lines = text.split("\n"); cur = None; out = []; done = False
    for ln in lines:
        m = re.match(r"^\[([^\]]+)\]", ln)
        if m:
            cur = m.group(1)
        if not done and cur == section and re.match(rf"^{re.escape(key)}\s*=", ln):
            ln = f"{key} = {value}"; done = True
        out.append(ln)
    if not done:
        raise KeyError(f"{section}.{key}")
    return "\n".join(out)


def port(i, k):
    return 26656 + 10 * i + k  # k: 0 p2p, 1 rpc, 2 abci


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--nodes", type=int, default=4)
    ap.add_argument("--mode", default="sharded", choices=["sharded", "full", "plain"])
    ap.add_argument("--krule", default="f1")
    ap.add_argument("--behaviour", action="append", default=[], help="index:honest|lazy|accuser:p|lazy-after:h|withhold")
    ap.add_argument("--banks", type=int, default=8)
    ap.add_argument("--txs", type=int, default=300)
    ap.add_argument("--rate", type=float, default=20)
    ap.add_argument("--seconds", type=float, default=30)
    ap.add_argument("--drain", type=float, default=20)
    ap.add_argument("--threads", type=int, default=1)
    ap.add_argument("--fault-bank", type=int)
    ap.add_argument("--fault-every", type=int, default=10)
    ap.add_argument("--holders", type=int, default=5)
    ap.add_argument("--t", type=int, default=3)
    ap.add_argument("--wan", action="store_true")
    ap.add_argument("--delay-ms", type=float, default=40)
    ap.add_argument("--jitter-ms", type=float, default=10)
    ap.add_argument("--mbps", type=float, default=100)
    ap.add_argument("--equivocate", type=int, help="run a second signer with this validator's key")
    ap.add_argument("--kill", action="append", default=[], help="index:at_second")
    ap.add_argument("--quarantine", type=int, default=50)
    ap.add_argument("--no-repeat", action="store_true", help="do not repeat verdicts of the previous block (ablation)")
    ap.add_argument("--timeout-commit", default="200ms")
    ap.add_argument("--reuse-net", help="reuse keys and streams from this net directory")
    ap.add_argument("--audit", type=int, default=0, help="number of disclosure flows after the load")
    ap.add_argument("--audit-holders", default="0,1,2")
    ap.add_argument("--leak-holder", type=int)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    out = os.path.abspath(a.out); os.makedirs(out, exist_ok=True)
    net = os.path.join(out, "net")
    shutil.rmtree(net, ignore_errors=True)
    n = a.nodes
    extra = 1 if a.equivocate is not None else 0
    subprocess.run([CMT, "testnet", "--v", str(n), "--n", str(extra), "--o", net, "--starting-ip-address", "127.0.0.1"], check=True, stdout=subprocess.DEVNULL)
    if extra:
        # The extra (non-validator) node becomes a second signer for validator `equivocate`.
        shutil.copy(os.path.join(net, f"node{a.equivocate}", "config", "priv_validator_key.json"), os.path.join(net, f"node{n}", "config", "priv_validator_key.json"))
        shutil.move(os.path.join(net, f"node{n}"), os.path.join(net, "twin"))
    ids = [subprocess.run([CMT, "show-node-id", "--home", os.path.join(net, f"node{i}")], capture_output=True, text=True).stdout.strip() for i in range(n)]
    homes = [os.path.join(net, f"node{i}") for i in range(n)] + ([os.path.join(net, "twin")] if extra else [])
    links = []
    for idx, home in enumerate(homes):
        i = idx if idx < n else n  # twin uses slot n
        cfgp = os.path.join(home, "config", "config.toml"); c = open(cfgp).read()
        peers = []
        for j in range(n):
            if idx < n and j <= idx:
                continue
            if idx >= n and j == a.equivocate:
                continue
            tgt = port(j, 0)
            if a.wan:
                lp = 30000 + 100 * i + j; links.append(f"{lp}:{tgt}:{i}:{j}"); tgt = lp
            peers.append(f"{ids[j]}@127.0.0.1:{tgt}")
        for sec, k, v in [(None, "proxy_app", f'"tcp://127.0.0.1:{port(i, 2)}"'), (None, "moniker", f'"node{i}"'), (None, "log_level", '"error"'),
                          ("rpc", "laddr", f'"tcp://127.0.0.1:{port(i, 1)}"'), ("rpc", "max_body_bytes", "10000000"),
                          ("p2p", "laddr", f'"tcp://127.0.0.1:{port(i, 0)}"'), ("p2p", "persistent_peers", '"' + ",".join(peers) + '"'),
                          ("p2p", "pex", "false"), ("p2p", "addr_book_strict", "false"), ("p2p", "allow_duplicate_ip", "true"),
                          ("p2p", "send_rate", "104857600"), ("p2p", "recv_rate", "104857600"), ("p2p", "max_packet_msg_payload_size", "10240"),
                          ("mempool", "size", "50000"), ("mempool", "cache_size", "100000"), ("mempool", "max_txs_bytes", "1073741824"),
                          ("consensus", "timeout_propose", '"20s"'), ("consensus", "timeout_commit", f'"{a.timeout_commit}"'),
                          ("consensus", "peer_gossip_sleep_duration", '"10ms"'), ("instrumentation", "prometheus", "false")]:
            c = set_toml(c, sec, k, v)
        open(cfgp, "w").write(c)
    gen = subprocess.run([os.path.join(BIN, "pptv-gen"), "--net", net, "--banks", str(a.banks), "--txs", str(a.txs), "--holders", str(a.holders), "--t", str(a.t)]
                         + (["--fault-bank", str(a.fault_bank), "--fault-every", str(a.fault_every)] if a.fault_bank is not None else [])
                         + (["--reuse-keys", os.path.abspath(a.reuse_net)] if a.reuse_net else []), capture_output=True, text=True, check=True)
    if extra:
        shutil.copy(os.path.join(net, "node0", "config", "genesis.json"), os.path.join(net, "twin", "config", "genesis.json"))
        shutil.copy(os.path.join(net, f"node{a.equivocate}", "pptv_validator.json"), os.path.join(net, "twin", "pptv_validator.json"))
    beh = {int(x.split(":", 1)[0]): x.split(":", 1)[1] for x in a.behaviour}
    procs = []; logs = []
    def spawn(cmd, logname):
        f = open(os.path.join(out, logname), "w"); logs.append(f)
        p = subprocess.Popen(cmd, stdout=f, stderr=subprocess.STDOUT, preexec_fn=os.setsid); procs.append(p); return p
    if a.wan:
        spawn([os.path.join(BIN, "linkproxy"), "--links", ",".join(links), "--delay-ms", str(a.delay_ms), "--jitter-ms", str(a.jitter_ms), "--mbps", str(a.mbps)], "linkproxy.log")
    node_procs = {}
    for idx, home in enumerate(homes):
        i = idx if idx < n else n
        cmd = [os.path.join(BIN, "pptv-node"), "--abci", f"127.0.0.1:{port(i, 2)}", "--home", home, "--mode", a.mode, "--krule", a.krule,
               "--threads", str(a.threads), "--quarantine", str(a.quarantine), "--log", os.path.join(out, f"blocks_{i if idx < n else 'twin'}.csv")] + (["--no-repeat"] if a.no_repeat else [])
        if idx in beh:
            cmd += ["--behaviour", beh[idx]]
        app = spawn(cmd, f"app{i}.log")
        time.sleep(0.2)
        cmt = spawn([CMT, "start", "--home", home], f"cmt{i}.log")
        node_procs[i] = (app, cmt)
    def height():
        try:
            return int(rpc(port(0, 1), "status")["sync_info"]["latest_block_height"])
        except Exception:
            return 0
    t0 = time.time()
    while height() < 3:
        if time.time() - t0 > 60:
            print("testnet did not start; see", out); stop(procs, logs); sys.exit(1)
        time.sleep(0.5)
    start_h = height()
    killers = []
    for k in a.kill:
        idx, at = k.split(":"); killers.append((float(at), int(idx)))
    rpcs = ",".join(f"http://127.0.0.1:{port(i, 1)}" for i in range(n) if i not in [int(k.split(':')[0]) for k in a.kill])
    load = subprocess.Popen([os.path.join(BIN, "pptv-load"), "--net", net, "--rpc", rpcs, "--rate", str(a.rate), "--seconds", str(a.seconds),
                             "--out", os.path.join(out, "submit.csv")], stderr=open(os.path.join(out, "load.log"), "w"))
    lt0 = time.time()
    while load.poll() is None:
        for at, idx in list(killers):
            if time.time() - lt0 >= at:
                for p in node_procs[idx]:
                    os.killpg(p.pid, signal.SIGKILL)
                killers.remove((at, idx)); print(f"killed node{idx} at {at}s")
        time.sleep(0.2)
    # Drain: wait until the mempool is empty and the pipeline has been applied.
    t1 = time.time()
    while time.time() - t1 < a.drain:
        try:
            if int(rpc(port(0, 1), "num_unconfirmed_txs")["n_txs"]) == 0 and (abci_query(port(0, 1), "/stats") or {}).get("pipeline", 1) == 0:
                break
        except Exception:
            pass
        time.sleep(1)
    time.sleep(2)
    end_h = height()
    stats = {i: abci_query(port(i, 1), "/stats") for i in range(n)}
    trust = abci_query(port(0, 1), "/trust")
    # Commit height of each submitted transfer, for latency.
    applied = {}
    ids = [ln.split(",")[2] for ln in open(os.path.join(out, "submit.csv")).read().split("\n")[1:] if ln]
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(8) as ex:
        for txid, r in zip(ids, ex.map(lambda t: abci_query(port(0, 1), f"/tx/{t}"), ids)):
            if r:
                applied[txid] = r["height"]
    audits = []; leak = None
    rpcs_all = ",".join(f"http://127.0.0.1:{port(i, 1)}" for i in range(n))
    txids = list(applied.keys())
    for q in range(a.audit):
        if not txids:
            break
        tgt = "amount" if q % 2 == 0 else "balance"
        r = subprocess.run([os.path.join(BIN, "pptv-audit"), "flow", "--net", net, "--rpc", rpcs_all, "--txid", txids[(q * 7919) % len(txids)], "--req-id", str(q + 1),
                            "--target", tgt, "--holders", a.audit_holders], capture_output=True, text=True)
        try:
            audits.append(json.loads(r.stdout.strip().split("\n")[-1]))
        except Exception:
            audits.append({"error": r.stderr[-500:]})
    if a.leak_holder is not None and txids:
        r = subprocess.run([os.path.join(BIN, "pptv-audit"), "leak", "--net", net, "--rpc", rpcs_all, "--txid", txids[0], "--req-id", "999999", "--holder", str(a.leak_holder)],
                           capture_output=True, text=True)
        try:
            leak = json.loads(r.stdout.strip().split("\n")[-1])
        except Exception:
            leak = {"error": r.stderr[-500:]}
        time.sleep(3)
    if a.audit or a.leak_holder is not None:
        stats = {i: abci_query(port(i, 1), "/stats") for i in range(n)}
        trust = abci_query(port(0, 1), "/trust")
    json.dump({"audits": audits, "leak": leak, "args": vars(a), "gen": json.loads(gen.stdout.strip().split("\n")[-1]), "start_height": start_h, "end_height": end_h,
               "stats": stats, "trust": trust, "applied_height": applied}, open(os.path.join(out, "summary.json"), "w"), indent=1)
    stop(procs, logs)
    print(json.dumps({"out": out, "heights": [start_h, end_h], "applied": len(applied), "stats0": stats.get(0)}))


def stop(procs, logs):
    for p in procs:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except Exception:
            pass
    for f in logs:
        f.close()


if __name__ == "__main__":
    main()
