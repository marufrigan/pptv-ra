//! Regulator and key-share holder tools for logged threshold disclosure (Algorithm 4).
//!
//! pptv-audit flow  --net <dir> --rpc <url,url,...> --txid <hex> --req-id 1 [--target amount|balance] [--holders 0,1,2]
//!     files a signed request, waits for it to be committed, lets each holder check the request on
//!     its own node and release a bound partial decryption, combines t shares and checks the result
//!     against the receiver's own decryption.
//! pptv-audit leak  --net <dir> --rpc <url> --txid <hex> --req-id 99 --holder 1
//!     a holder releases a share for a request that was never logged; the share is reported as E3.
use base64::Engine;
use pptv_ra::crypto::*;
use pptv_ra::genesis::*;
use pptv_ra::msgs::{AppTx, DiscRequest};
use pptv_ra::protocol::*;
use pptv_ra::wire::{hex, unhex};
use serde_json::{json, Value};
use std::time::Instant;

fn arg(a: &[String], k: &str) -> Option<String> { a.iter().position(|x| x == k).and_then(|i| a.get(i + 1).cloned()) }
fn call(rpc: &str, method: &str, params: Value) -> Value {
    let r: Value = ureq::post(rpc).send_json(json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})).expect("rpc").into_json().unwrap();
    r["result"].clone()
}
fn query(rpc: &str, path: &str) -> Option<Value> {
    let r = call(rpc, "abci_query", json!({"path": path}));
    if r["response"]["code"].as_u64().unwrap_or(0) != 0 { return None; }
    let v = base64::engine::general_purpose::STANDARD.decode(r["response"]["value"].as_str()?).ok()?;
    serde_json::from_slice(&v).ok()
}
fn read_json(p: &str) -> Value { serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap() }
fn broadcast_commit(rpc: &str, tx: &AppTx) -> Value { call(rpc, "broadcast_tx_commit", json!({"tx": base64::engine::general_purpose::STANDARD.encode(tx.to_bytes())})) }

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let cmd = a.get(1).cloned().unwrap_or_default();
    let net = arg(&a, "--net").expect("--net");
    let rpcs: Vec<String> = arg(&a, "--rpc").unwrap().split(',').map(String::from).collect();
    let txid_hex = arg(&a, "--txid").expect("--txid");
    let txid: [u8; 32] = unhex(&txid_hex).unwrap().try_into().unwrap();
    let req_id: u64 = arg(&a, "--req-id").map(|s| s.parse().unwrap()).unwrap_or(1);
    let target = match arg(&a, "--target").as_deref() { Some("balance") => Target::Balance, _ => Target::Amount };
    let p = Params::new();
    let app = read_json(&format!("{net}/keys/app_state.json"));
    let vks: Vec<_> = app["holder_vks"].as_array().unwrap().iter().map(|x| hex_pt(x.as_str().unwrap())).collect();
    let t = app["t"].as_u64().unwrap() as usize;
    let txv = query(&rpcs[0], &format!("/tx/{txid_hex}")).expect("transfer not applied");
    let tx = Tx::from_bytes(&unhex(txv["tx"].as_str().unwrap()).unwrap()).unwrap();
    let holder_file = |j: usize| read_json(&format!("{net}/keys/holder{j}.json"));
    match cmd.as_str() {
        "flow" => {
            let holders: Vec<usize> = arg(&a, "--holders").unwrap_or("0,1,2".into()).split(',').map(|s| s.parse().unwrap()).collect();
            let reg = hex_sk(read_json(&format!("{net}/keys/regulator.json"))["sk"].as_str().unwrap());
            let t0 = Instant::now();
            let r = broadcast_commit(&rpcs[0], &AppTx::Request(DiscRequest::new(&reg, req_id, txid, target, 7)));
            let commit_ms = t0.elapsed().as_secs_f64() * 1e3;
            let committed_height = r["height"].as_str().map(|s| s.parse::<u64>().unwrap()).unwrap_or(0);
            let bsgs = Bsgs::new(&p, 18);
            let mut shares = vec![]; let mut per_holder = vec![];
            for &j in &holders {
                let hf = holder_file(j); let node = &rpcs[j % rpcs.len()];
                let t1 = Instant::now();
                // Algorithm 4, line 5: the holder checks the request on its own node before releasing.
                let q = loop { if let Some(q) = query(node, &format!("/req/{req_id}")) { break q; } std::thread::sleep(std::time::Duration::from_millis(20)); };
                assert_eq!(q["txid"].as_str().unwrap(), txid_hex);
                let ctx = ShareCtx { req_id, txid, logged_height: q["height"].as_u64().unwrap(), target };
                let sh = partial_decrypt(&p, hf["idx"].as_u64().unwrap(), &hex_sc(hf["w"].as_str().unwrap()), &hex_pt(hf["vk"].as_str().unwrap()), &tx, &ctx);
                per_holder.push(t1.elapsed().as_secs_f64() * 1e3);
                shares.push((sh, ctx));
            }
            let ctx = shares[0].1;
            let t2 = Instant::now();
            let sh: Vec<Share> = shares.into_iter().map(|x| x.0).collect();
            let opened = combine_disclose(&p, &bsgs, &vks, t, &tx, &ctx, &sh);
            let combine_ms = t2.elapsed().as_secs_f64() * 1e3;
            // Check against the receiver's own decryption (amount) or the sender's remaining balance.
            let check = match target {
                Target::Amount => { let rb = read_json(&format!("{net}/keys/bank{}.json", tx.to)); decrypt_amount(&p, &bsgs, &tx, R, &hex_sc(rb["enc_sk"].as_str().unwrap())) }
                Target::Balance => None,
            };
            println!("{}", json!({"req_id": req_id, "target": format!("{:?}", target), "committed_height": committed_height, "logged_height": ctx.logged_height,
                "request_to_final_ms": commit_ms, "holder_ms": per_holder, "combine_ms": combine_ms, "total_ms": t0.elapsed().as_secs_f64() * 1e3,
                "opened": opened.ok(), "receiver_decrypts": check, "matches": check.map(|c| Some(c) == opened.ok())}));
        }
        "leak" => {
            let j: usize = arg(&a, "--holder").map(|s| s.parse().unwrap()).unwrap_or(1);
            let hf = holder_file(j);
            let h = call(&rpcs[0], "status", json!({}))["sync_info"]["latest_block_height"].as_str().unwrap().parse::<u64>().unwrap();
            let ctx = ShareCtx { req_id, txid, logged_height: h, target };
            let sh = partial_decrypt(&p, hf["idx"].as_u64().unwrap(), &hex_sc(hf["w"].as_str().unwrap()), &hex_pt(hf["vk"].as_str().unwrap()), &tx, &ctx);
            let r = broadcast_commit(&rpcs[0], &AppTx::ShareEvidence { ctx, share: sh });
            let trust = query(&rpcs[0], "/trust").unwrap();
            println!("{}", json!({"reported_at": r["height"], "offences": trust["offences"], "eligible": trust["eligible"], "txid": hex(&txid)}));
        }
        _ => eprintln!("usage: pptv-audit flow|leak ..."),
    }
}
