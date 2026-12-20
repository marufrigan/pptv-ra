//! Testnet set-up: builds the PPTV-RA registry from CometBFT node directories, runs the dealer-free
//! committee key generation, writes key files and pre-generates each bank's transfer stream.
//!
//! pptv-gen --net <dir with node0..node{n-1}> --banks 8 --txs 2000 --holders 5 --t 3
//!          [--fault-bank 7] [--seed-amounts 1]   (the fault bank sends only invalid transfers)
use pptv_ra::crypto::*;
use pptv_ra::dkg::run_dkg;
use pptv_ra::genesis::*;
use pptv_ra::msgs::AppTx;
use pptv_ra::protocol::*;
use pptv_ra::wire::{hex, W};
use base64::Engine;
use curve25519_dalek_ng::scalar::Scalar;
use ed25519_dalek::SigningKey;
use rand::{rngs::OsRng, Rng};
use serde_json::{json, Value};

fn arg(a: &[String], k: &str) -> Option<String> { a.iter().position(|x| x == k).and_then(|i| a.get(i + 1).cloned()) }

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let net = arg(&a, "--net").expect("--net");
    let nbanks: u32 = arg(&a, "--banks").map(|s| s.parse().unwrap()).unwrap_or(8);
    let ntx: usize = arg(&a, "--txs").map(|s| s.parse().unwrap()).unwrap_or(1000);
    let nh: usize = arg(&a, "--holders").map(|s| s.parse().unwrap()).unwrap_or(5);
    let t: usize = arg(&a, "--t").map(|s| s.parse().unwrap()).unwrap_or(3);
    let fault_bank: Option<u32> = arg(&a, "--fault-bank").map(|s| s.parse().unwrap());
    let fault_every: usize = arg(&a, "--fault-every").map(|s| s.parse().unwrap()).unwrap_or(10);
    let p = Params::new();
    let b64 = base64::engine::general_purpose::STANDARD;
    // Validators from the CometBFT node directories.
    let mut nodes = vec![];
    for i in 0.. { let d = format!("{net}/node{i}"); if !std::path::Path::new(&d).exists() { break; } nodes.push(d); }
    let mut validators = vec![];
    for (i, d) in nodes.iter().enumerate() {
        let k: Value = serde_json::from_str(&std::fs::read_to_string(format!("{d}/config/priv_validator_key.json")).unwrap()).unwrap();
        let pubb = b64.decode(k["pub_key"]["value"].as_str().unwrap()).unwrap();
        let vsk = SigningKey::generate(&mut OsRng);
        std::fs::write(format!("{d}/pptv_validator.json"), json!({"index": i, "verdict_sk": hex(vsk.as_bytes())}).to_string()).unwrap();
        validators.push(json!({"name": format!("node{i}"), "addr": k["address"].as_str().unwrap().to_lowercase(), "pub": hex(&pubb),
            "verdict_vk": hex(vsk.verifying_key().as_bytes()), "power": 10}));
    }
    if let Some(src) = arg(&a, "--reuse-keys") {
        // Reuse banks, committee, regulator and transfer streams; only the validator registry changes.
        std::fs::create_dir_all(format!("{net}/keys")).unwrap();
        for e in std::fs::read_dir(format!("{src}/keys")).unwrap().flatten() { std::fs::copy(e.path(), format!("{net}/keys/{}", e.file_name().to_string_lossy())).unwrap(); }
        let mut st: Value = serde_json::from_str(&std::fs::read_to_string(format!("{net}/keys/app_state.json")).unwrap()).unwrap();
        let nh = st["holder_vks"].as_array().unwrap().len();
        let chain = { let g: Value = serde_json::from_str(&std::fs::read_to_string(format!("{}/config/genesis.json", nodes[0])).unwrap()).unwrap(); g["chain_id"].as_str().unwrap().to_string() };
        st["chain"] = json!(chain); st["validators"] = json!(validators);
        st["holder_validator"] = json!((0..nh).map(|j| if j < nodes.len() { json!(j) } else { Value::Null }).collect::<Vec<_>>());
        std::fs::write(format!("{net}/keys/app_state.json"), st.to_string()).unwrap();
        for d in &nodes {
            let gp = format!("{d}/config/genesis.json");
            let mut g: Value = serde_json::from_str(&std::fs::read_to_string(&gp).unwrap()).unwrap();
            g["app_state"] = st.clone();
            g["consensus_params"]["abci"]["vote_extensions_enable_height"] = json!("1");
            g["consensus_params"]["block"]["max_bytes"] = json!("22020096");
            std::fs::write(&gp, serde_json::to_string_pretty(&g).unwrap()).unwrap();
        }
        println!("{}", json!({"nodes": nodes.len(), "reused": src}));
        return;
    }
    // Dealer-free committee.
    let dkg = run_dkg(&p, nh, t, None).expect("dkg");
    std::fs::create_dir_all(format!("{net}/keys")).unwrap();
    for (j, (idx, w)) in dkg.shares.iter().enumerate() {
        std::fs::write(format!("{net}/keys/holder{j}.json"), json!({"idx": idx, "w": sc_hex(w), "vk": pt_hex(&dkg.vks[j])}).to_string()).unwrap();
    }
    let reg_sk = SigningKey::generate(&mut OsRng);
    std::fs::write(format!("{net}/keys/regulator.json"), json!({"sk": hex(reg_sk.as_bytes())}).to_string()).unwrap();
    // Banks with encrypted genesis balances.
    let start: u64 = 1 << 50;
    let mut banks = vec![]; let mut accounts = vec![]; let mut avails = vec![];
    for id in 0..nbanks {
        let b = Bank::new(&p, id, start);
        let rho = Scalar::random(&mut OsRng);
        let avail = Ct { c: Scalar::from(start) * p.g() + rho * p.h(), d: rho * b.enc.pk };
        accounts.push(account_json(id, &b.enc.pk, &b.sig.verifying_key(), &avail));
        std::fs::write(format!("{net}/keys/bank{id}.json"), json!({"id": id, "enc_sk": sc_hex(&b.enc.sk), "sig_sk": hex(b.sig.as_bytes()), "balance": start}).to_string()).unwrap();
        avails.push(avail); banks.push(b);
    }
    let chain = nodes.first().map(|d| { let g: Value = serde_json::from_str(&std::fs::read_to_string(format!("{d}/config/genesis.json")).unwrap()).unwrap(); g["chain_id"].as_str().unwrap().to_string() }).unwrap_or("pptv".into());
    let app_state = json!({"chain": chain, "validators": validators, "pk_a": pt_hex(&dkg.pk_a), "holder_vks": dkg.vks.iter().map(pt_hex).collect::<Vec<_>>(), "t": t,
        "holder_validator": (0..nh).map(|j| if j < nodes.len() { json!(j) } else { Value::Null }).collect::<Vec<_>>(), "regulator_vk": hex(reg_sk.verifying_key().as_bytes()), "accounts": accounts});
    std::fs::write(format!("{net}/keys/app_state.json"), app_state.to_string()).unwrap();
    for d in &nodes {
        let gp = format!("{d}/config/genesis.json");
        let mut g: Value = serde_json::from_str(&std::fs::read_to_string(&gp).unwrap()).unwrap();
        g["app_state"] = app_state.clone();
        g["consensus_params"]["abci"]["vote_extensions_enable_height"] = json!("1");
        g["consensus_params"]["block"]["max_bytes"] = json!("22020096");
        std::fs::write(&gp, serde_json::to_string_pretty(&g).unwrap()).unwrap();
    }
    // Pre-generated transfer streams (each bank's state evolves only through its own transfers).
    let pks: Vec<_> = banks.iter().map(|b| b.enc.pk).collect();
    let jobs: Vec<(usize, Bank, Ct)> = banks.into_iter().zip(avails).enumerate().map(|(i, (b, a))| (i, b, a)).collect();
    let threads = std::thread::available_parallelism().map(|x| x.get()).unwrap_or(1);
    let (p, pks, net2) = (&p, &pks, &net);
    std::thread::scope(|sc| {
        let mut buckets: Vec<Vec<(usize, Bank, Ct)>> = (0..threads).map(|_| vec![]).collect();
        for (k, j) in jobs.into_iter().enumerate() { buckets[k % threads].push(j); }
        for bucket in buckets { sc.spawn(move || {
            let mut rng = rand::thread_rng();
            for (i, mut b, mut avail) in bucket {
                let mut w = W::new(); let mut faults = 0; let mut bad_ids: Vec<String> = vec![];
                for _k in 0..ntx {
                    let mut to = rng.gen_range(0..pks.len() as u32); if to == b.id { to = (to + 1) % pks.len() as u32; }
                    let amt = 10f64.powf(rng.gen_range(2.0..9.0)) as u64;
                    if fault_bank == Some(b.id) {
                        // The faulty bank sends only invalid transfers. They all reuse its next nonce, so its
                        // account never advances and every one of them stays admissible until it is rejected.
                        let f = match faults % 4 { 0 => Fault::ForeignRangeProof, 1 => Fault::FalseBalance(0), 2 => Fault::BadRegulatorHandle, _ => Fault::BadBalanceHandle };
                        faults += 1;
                        let bad = create_tx(p, &b, &avail, b.nonce, &b.enc.pk, &pks[to as usize], &dkg_pk(p, net2), to, amt, f);
                        bad_ids.push(format!("{},{:?}", hex(&bad.id()), f));
                        w.bytes(&AppTx::Transfer(Box::new(bad)).to_bytes());
                        let _ = fault_every;
                        continue;
                    }
                    let tx = create_tx(p, &b, &avail, b.nonce, &b.enc.pk, &pks[to as usize], &dkg_pk(p, net2), to, amt, Fault::None);
                    avail = avail.sub(&tx.amount_ct(S)); b.nonce += 1; b.balance -= amt;
                    w.bytes(&AppTx::Transfer(Box::new(tx)).to_bytes());
                }
                std::fs::write(format!("{net2}/keys/txs_bank{i}.bin"), &w.b).unwrap();
                if !bad_ids.is_empty() { std::fs::write(format!("{net2}/keys/faulty_bank{i}.csv"), bad_ids.join("\n")).unwrap(); }
                eprintln!("bank {i}: {ntx} transfers, {faults} faulty");
            }
        }); }
    });
    println!("{}", json!({"nodes": nodes.len(), "banks": nbanks, "txs_per_bank": ntx, "holders": nh, "t": t, "dkg_cost": format!("{:?}", dkg.cost)}));
}

fn dkg_pk(_p: &Params, net: &str) -> curve25519_dalek_ng::ristretto::RistrettoPoint {
    thread_local! { static PK: std::cell::RefCell<Option<curve25519_dalek_ng::ristretto::RistrettoPoint>> = const { std::cell::RefCell::new(None) }; }
    PK.with(|c| { if c.borrow().is_none() { let v: Value = serde_json::from_str(&std::fs::read_to_string(format!("{net}/keys/app_state.json")).unwrap()).unwrap();
        *c.borrow_mut() = Some(hex_pt(v["pk_a"].as_str().unwrap())); } c.borrow().unwrap() })
}
