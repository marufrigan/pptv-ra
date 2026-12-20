//! Open-loop load generator: replays the pre-generated transfer streams to CometBFT RPC endpoints at
//! a fixed aggregate rate and records the submission time of every transfer.
//!
//! pptv-load --net <dir> --rpc http://127.0.0.1:26657,http://127.0.0.1:26667 --rate 50 --seconds 60 --out submit.csv
use base64::Engine;
use pptv_ra::msgs::AppTx;
use pptv_ra::wire::{hex, R};
use std::io::Write;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn arg(a: &[String], k: &str) -> Option<String> { a.iter().position(|x| x == k).and_then(|i| a.get(i + 1).cloned()) }

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let net = arg(&a, "--net").expect("--net");
    let rpcs: Vec<String> = arg(&a, "--rpc").unwrap_or("http://127.0.0.1:26657".into()).split(',').map(String::from).collect();
    let rate: f64 = arg(&a, "--rate").map(|s| s.parse().unwrap()).unwrap_or(20.0);
    let secs: f64 = arg(&a, "--seconds").map(|s| s.parse().unwrap()).unwrap_or(30.0);
    let out = arg(&a, "--out").unwrap_or("submit.csv".into());
    let mut streams = vec![];
    for i in 0.. { let f = format!("{net}/keys/txs_bank{i}.bin"); match std::fs::read(&f) { Ok(b) => streams.push(b), Err(_) => break } }
    let nb = streams.len();
    let per = rate / nb as f64;
    let start = Instant::now();
    let rows = std::sync::Mutex::new(vec![]);
    std::thread::scope(|sc| {
        for (i, s) in streams.iter().enumerate() {
            let (rpc, rows) = (rpcs[i % rpcs.len()].clone(), &rows);
            sc.spawn(move || {
                let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(10)).build();
                let b64 = base64::engine::general_purpose::STANDARD;
                let mut r = R::new(s); let mut k = 0usize;
                // Stagger the banks so the aggregate arrival process is smooth.
                let offset = i as f64 / rate;
                while !r.done() {
                    let tx = r.bytes().unwrap();
                    let due = offset + k as f64 / per;
                    if due > secs { break; }
                    let now = start.elapsed().as_secs_f64();
                    if due > now { std::thread::sleep(Duration::from_secs_f64(due - now)); }
                    let id = match AppTx::from_bytes(tx) { Ok(AppTx::Transfer(t)) => hex(&t.id()), _ => String::new() };
                    let ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64() * 1e3;
                    let body = serde_json::json!({"jsonrpc": "2.0", "id": k, "method": "broadcast_tx_sync", "params": {"tx": b64.encode(tx)}});
                    let code = match agent.post(&rpc).send_json(body) {
                        Ok(resp) => resp.into_json::<serde_json::Value>().ok().and_then(|v| v["result"]["code"].as_i64()).unwrap_or(-1),
                        Err(_) => -2 };
                    rows.lock().unwrap().push((i, k, id, ms, code));
                    k += 1;
                }
            });
        }
    });
    let mut f = std::fs::File::create(&out).unwrap();
    writeln!(f, "bank,seq,txid,submit_ms,code").unwrap();
    let rows = rows.into_inner().unwrap();
    let ok = rows.iter().filter(|r| r.4 == 0).count();
    for (i, k, id, ms, code) in &rows { writeln!(f, "{i},{k},{id},{ms:.3},{code}").unwrap(); }
    eprintln!("submitted {} ({} accepted by CheckTx) in {:.1}s", rows.len(), ok, start.elapsed().as_secs_f64());
}
