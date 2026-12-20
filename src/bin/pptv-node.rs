//! PPTV-RA validator application for CometBFT 0.38 (ABCI 2.0).
//!
//! CheckTx: decoding and signatures. PrepareProposal / ProcessProposal / ExtendVote /
//! FinalizeBlock: see `pptv_ra::state`. Vote extensions carry the signed verdicts of
//! accountable verification sharding; duplicate-vote evidence from CometBFT is E1.
//!
//! Usage: pptv-node --abci 127.0.0.1:26658 --home <node dir> --mode sharded|full
//!                  [--behaviour honest|lazy|accuser:<p>] [--threads 1] [--krule f1|2f1|all] [--log blocks.csv]
use pptv_ra::crypto::Params;
use pptv_ra::genesis::*;
use pptv_ra::msgs::AppTx;
use pptv_ra::state::*;
use pptv_ra::wire::{hex, unhex};
use serde_json::json;
use std::io::Write;
use std::sync::{Arc, Mutex};
use tendermint_abci::{Application, ServerBuilder};
use tendermint_proto::v0_38::abci::*;
use tendermint_proto::v0_38::crypto::{public_key, PublicKey};

struct Node {
    st: Option<State>,
    cfg: Config,
    me: u32,
    sk: ed25519_dalek::SigningKey,
    behaviour: Behaviour,
    log: Option<std::fs::File>,
    timing: std::fs::File,
    p: Arc<Params>,
}

#[derive(Clone)]
struct App(Arc<Mutex<Node>>);

fn arg(args: &[String], k: &str) -> Option<String> { args.iter().position(|a| a == k).and_then(|i| args.get(i + 1).cloned()) }
fn now_ms() -> f64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64() * 1e3 }

impl Node {
    fn st(&mut self) -> &mut State { self.st.as_mut().expect("init_chain first") }
    fn tlog(&mut self, what: &str, h: i64, ms: f64, n: usize) { let _ = writeln!(self.timing, "{},{},{},{:.3},{}", now_ms() as i64, what, h, ms, n); }
}

impl Application for App {
    fn info(&self, _r: RequestInfo) -> ResponseInfo {
        ResponseInfo { data: "pptv-ra".into(), version: "0.2.0".into(), app_version: 1, last_block_height: 0, last_block_app_hash: Default::default() }
    }
    fn init_chain(&self, r: RequestInitChain) -> ResponseInitChain {
        let mut n = self.0.lock().unwrap();
        let v: serde_json::Value = serde_json::from_slice(&r.app_state_bytes).expect("app_state");
        let (reg, accounts) = registry_from_json(&v);
        let st = State::new(reg, n.cfg.clone(), n.p.clone(), accounts);
        let h = st.app_hash();
        n.st = Some(st);
        ResponseInitChain { consensus_params: None, validators: vec![], app_hash: h.into() }
    }
    fn query(&self, r: RequestQuery) -> ResponseQuery {
        let mut n = self.0.lock().unwrap();
        let st = n.st();
        let parts: Vec<&str> = r.path.trim_start_matches('/').split('/').collect();
        let val: Option<Vec<u8>> = match parts.as_slice() {
            ["account", id] => id.parse::<u32>().ok().and_then(|id| st.accounts.get(&id)).map(|a| json!({
                "avail_c": pt_hex(&a.avail.c), "avail_d": pt_hex(&a.avail.d), "pending_c": pt_hex(&a.pending.c), "pending_d": pt_hex(&a.pending.d), "nonce": a.nonce}).to_string().into_bytes()),
            ["req", id] => id.parse::<u64>().ok().and_then(|id| st.requests.get(&id)).map(|(q, h)| json!({
                "txid": hex(&q.txid), "target": q.target.code(), "purpose": q.purpose, "height": h}).to_string().into_bytes()),
            ["tx", id] => unhex(id).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()).and_then(|k| st.txstore.get(&k)).map(|(b, h)| json!({"tx": hex(b), "height": h}).to_string().into_bytes()),
            ["trust"] => Some(json!({"height": st.height, "eligible": st.eligible(), "trust": st.trust.iter().map(|t| json!({"tau": t.tau, "quarantine": t.quarantine, "offences": t.offences, "revoked": t.revoked})).collect::<Vec<_>>(),
                "offences": st.offences.iter().map(|o| json!({"height": o.height, "validator": o.validator, "holder": o.holder, "kind": o.kind})).collect::<Vec<_>>()}).to_string().into_bytes()),
            ["stats"] => { let c = &st.counters; Some(json!({"height": st.height, "applied": c.applied, "dropped": c.dropped, "verifications": c.verifications, "verify_ms": c.verify_ms,
                "fallbacks": c.fallbacks, "disputes": c.disputes, "requests_logged": c.requests_logged, "requests_denied": c.requests_denied,
                "evidence_accepted": c.evidence_accepted, "evidence_rejected": c.evidence_rejected, "pipeline": st.pipeline.len()}).to_string().into_bytes()) }
            _ => None,
        };
        match val { Some(v) => ResponseQuery { code: 0, value: v.into(), height: n.st().height as i64, ..Default::default() },
                    None => ResponseQuery { code: 1, log: "not found".into(), ..Default::default() } }
    }
    fn check_tx(&self, r: RequestCheckTx) -> ResponseCheckTx {
        let mut n = self.0.lock().unwrap();
        match n.st().check_tx(&r.tx) { Ok(()) => ResponseCheckTx { code: 0, ..Default::default() },
            Err(e) => ResponseCheckTx { code: 1, log: e.into(), ..Default::default() } }
    }
    fn prepare_proposal(&self, r: RequestPrepareProposal) -> ResponsePrepareProposal {
        let mut n = self.0.lock().unwrap();
        let t0 = now_ms();
        let mut exts: Vec<Vec<u8>> = r.local_last_commit.map(|c| c.votes.into_iter().filter(|v| !v.vote_extension.is_empty()).map(|v| v.vote_extension.to_vec()).collect()).unwrap_or_default();
        if n.behaviour == Behaviour::Withhold { exts.clear(); } // a Byzantine proposer that leaves every verdict out
        let mem: Vec<Vec<u8>> = r.txs.into_iter().map(|t| t.to_vec()).collect();
        let txs = n.st().prepare(r.height as u64, mem, r.max_tx_bytes.max(0) as usize, exts);
        let k = txs.len(); n.tlog("prepare", r.height, now_ms() - t0, k);
        ResponsePrepareProposal { txs: txs.into_iter().map(Into::into).collect() }
    }
    fn process_proposal(&self, r: RequestProcessProposal) -> ResponseProcessProposal {
        let mut n = self.0.lock().unwrap();
        let t0 = now_ms();
        let txs: Vec<Vec<u8>> = r.txs.iter().map(|t| t.to_vec()).collect();
        let ok = match (n.cfg.mode, n.behaviour) {
            (_, Behaviour::Lazy) => true,
            (_, Behaviour::LazyAfter(h0)) if r.height as u64 >= h0 => true,
            (Mode::Full, _) => n.st().process_full(&txs),
            (Mode::Sharded, _) => n.st().process_sharded(r.height as u64, &txs),
            (Mode::Plain, _) => n.st().process_plain(&txs),
        };
        n.tlog("process", r.height, now_ms() - t0, txs.len());
        let s = if ok { response_process_proposal::ProposalStatus::Accept } else { response_process_proposal::ProposalStatus::Reject };
        ResponseProcessProposal { status: s as i32 }
    }
    fn extend_vote(&self, r: RequestExtendVote) -> ResponseExtendVote {
        let mut n = self.0.lock().unwrap();
        if n.cfg.mode != Mode::Sharded { return Default::default(); }
        let t0 = now_ms();
        let txs: Vec<Vec<u8>> = r.txs.iter().map(|t| t.to_vec()).collect();
        let (me, sk, b) = (n.me, n.sk.clone(), n.behaviour);
        let ext = n.st().extend_vote(r.height as u64, &txs, me, &sk, b);
        n.tlog("extend", r.height, now_ms() - t0, txs.len());
        ResponseExtendVote { vote_extension: ext.into() }
    }
    fn verify_vote_extension(&self, r: RequestVerifyVoteExtension) -> ResponseVerifyVoteExtension {
        let mut n = self.0.lock().unwrap();
        let mode = n.cfg.mode;
        let st = n.st();
        let keys: Vec<_> = st.reg.validators.iter().map(|v| v.verdict_vk).collect();
        let ok = mode != Mode::Sharded || r.vote_extension.is_empty()
            || pptv_ra::msgs::VerdictExt::open(&r.vote_extension, &st.reg.chain, &keys).map(|x| x.height == r.height as u64
                && st.reg.validators.get(x.validator as usize).map(|v| v.cmt_addr.as_slice() == r.validator_address.as_ref()).unwrap_or(false)).unwrap_or(false);
        let s = if ok { response_verify_vote_extension::VerifyStatus::Accept } else { response_verify_vote_extension::VerifyStatus::Reject };
        ResponseVerifyVoteExtension { status: s as i32 }
    }
    fn finalize_block(&self, r: RequestFinalizeBlock) -> ResponseFinalizeBlock {
        let mut n = self.0.lock().unwrap();
        let t0 = now_ms();
        let height = r.height as u64;
        let time_ms = r.time.map(|t| t.seconds * 1000 + (t.nanos / 1_000_000) as i64).unwrap_or(0);
        let st = n.st();
        let idx_of = |addr: &[u8]| st.reg.validators.iter().position(|v| v.cmt_addr.as_slice() == addr).map(|i| i as u32);
        let mis: Vec<u32> = r.misbehavior.iter().filter_map(|m| m.validator.as_ref().and_then(|v| idx_of(&v.address))).collect();
        let signed: Vec<u32> = r.decided_last_commit.as_ref().map(|c| c.votes.iter().filter(|v| v.block_id_flag == 2).filter_map(|v| v.validator.as_ref().and_then(|x| idx_of(&x.address))).collect()).unwrap_or_default();
        let txs: Vec<Vec<u8>> = r.txs.iter().map(|t| t.to_vec()).collect();
        let ups = st.finalize(height, time_ms, &txs, &mis, &signed);
        let app_hash = st.app_hash();
        let lg = st.log.last().cloned().unwrap();
        let updates: Vec<ValidatorUpdate> = ups.iter().map(|(v, p)| ValidatorUpdate {
            pub_key: Some(PublicKey { sum: Some(public_key::Sum::Ed25519(st.reg.validators[*v as usize].cmt_pub.to_vec().into())) }), power: *p }).collect();
        let tx_results = txs.iter().map(|b| ExecTxResult { code: if AppTx::from_bytes(b).is_ok() { 0 } else { 1 }, ..Default::default() }).collect();
        let fin_ms = now_ms() - t0;
        let k = txs.len(); n.tlog("finalize", r.height, fin_ms, k);
        if let Some(f) = n.log.as_mut() {
            let _ = writeln!(f, "{},{},{},{},{},{},{},{},{},{:.3},{:.3},{}", lg.height, lg.time_ms, now_ms() as i64, lg.ntx, lg.applied, lg.dropped, lg.fallbacks, lg.disputes, lg.omissions, lg.fin_verify_ms, fin_ms, lg.eligible);
            let _ = f.flush();
        }
        ResponseFinalizeBlock { events: vec![], tx_results, validator_updates: updates, consensus_param_updates: None, app_hash: app_hash.into() }
    }
    fn commit(&self) -> ResponseCommit { ResponseCommit { retain_height: 0 } }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let addr = arg(&args, "--abci").unwrap_or("127.0.0.1:26658".into());
    let home = arg(&args, "--home").expect("--home");
    let mut cfg = Config::default();
    cfg.mode = match arg(&args, "--mode").as_deref() { Some("full") => Mode::Full, Some("plain") => Mode::Plain, _ => Mode::Sharded };
    cfg.k_rule = match arg(&args, "--krule").as_deref() { Some("2f1") => KRule::TwoFPlusOne, Some("all") => KRule::All, _ => KRule::FPlusOne };
    cfg.threads = arg(&args, "--threads").map(|s| s.parse().unwrap()).unwrap_or(1);
    if let Some(q) = arg(&args, "--quarantine") { cfg.quarantine_blocks = q.parse().unwrap(); }
    if args.iter().any(|a| a == "--no-repeat") { cfg.repeat = false; }
    let behaviour = match arg(&args, "--behaviour").as_deref() {
        Some("lazy") => Behaviour::Lazy,
        Some("withhold") => Behaviour::Withhold,
        Some(s) if s.starts_with("lazy-after:") => Behaviour::LazyAfter(s[11..].parse().unwrap()),
        Some(s) if s.starts_with("accuser:") => Behaviour::FalseAccuser(s[8..].parse().unwrap()),
        _ => Behaviour::Honest,
    };
    let me: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{home}/pptv_validator.json")).expect("pptv_validator.json")).unwrap();
    let log = arg(&args, "--log").map(|p| { let mut f = std::fs::File::create(p).unwrap();
        writeln!(f, "height,block_time_ms,wall_ms,ntx,applied,dropped,fallbacks,disputes,omissions,verify_ms_finalize,finalize_ms,eligible").unwrap(); f });
    let timing = std::fs::File::create(format!("{home}/abci_timing.csv")).unwrap();
    let node = Node { st: None, cfg, me: me["index"].as_u64().unwrap() as u32, sk: hex_sk(me["verdict_sk"].as_str().unwrap()), behaviour, log, timing, p: Arc::new(Params::new()) };
    eprintln!("pptv-node: validator {} mode {:?} behaviour {:?} at {}", node.me, node.cfg.mode, node.behaviour, addr);
    let server = ServerBuilder::new(16 * 1024 * 1024).bind(addr, App(Arc::new(Mutex::new(node)))).expect("bind");
    server.listen().expect("listen");
}
