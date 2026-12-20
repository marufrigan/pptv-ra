//! The replicated PPTV-RA state machine, independent of the consensus engine.
//!
//! Two validation modes:
//! * `Full`: every validator verifies every transfer before voting (ProcessProposal); a block is
//!   applied in the height that commits it.
//! * `Sharded` (accountable verification sharding): each transfer of block h is assigned by hash to
//!   k = f+1 trust-eligible validators. They verify it while voting on h and put signed verdicts in
//!   their vote extensions; the proposer of h+1 carries those extensions in the block, and every
//!   replica applies the transfers of h when it finalises h+1. A transfer is applied without
//!   re-verification only if every assigned verifier signed VALID; otherwise every replica verifies
//!   it (a dispute or a fallback), and any signed verdict that contradicts the result is evidence.
//!   Because any f+1 validators include an honest one, no invalid transfer is applied while at most
//!   f eligible validators are Byzantine, whatever the others sign.
use crate::crypto::*;
use crate::msgs::*;
use crate::protocol::*;
use curve25519_dalek_ng::ristretto::RistrettoPoint;
use ed25519_dalek::{Verifier, VerifyingKey};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq)]
/// Full: every validator verifies every proof. Sharded: f + 1 assigned verifiers per transfer.
/// Plain: signatures and nonces only, no proof verification (same-hardware baseline for consensus cost).
pub enum Mode { Full, Sharded, Plain }
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum KRule { FPlusOne, TwoFPlusOne, All }

#[derive(Clone)]
pub struct ValidatorInfo { pub name: String, pub cmt_addr: [u8; 20], pub cmt_pub: [u8; 32], pub verdict_vk: VerifyingKey, pub power: i64 }

#[derive(Clone)]
pub struct Registry {
    pub chain: String,
    pub validators: Vec<ValidatorInfo>,
    pub pk_a: RistrettoPoint,
    pub holder_vks: Vec<RistrettoPoint>,
    pub t: usize,
    /// Key-share holder i is operated by the institution that runs validator holder_validator[i], if any.
    pub holder_validator: Vec<Option<u32>>,
    pub regulator_vk: VerifyingKey,
}

#[derive(Clone)]
pub struct Config {
    pub mode: Mode,
    /// Repeat each validator's verdicts on the previous block in its next vote extension.
    pub repeat: bool,
    pub k_rule: KRule,
    pub quarantine_blocks: u64,
    pub theta: f64,
    pub eps: f64,
    pub alpha: f64,
    pub revoke_after: u32,
    pub epoch_len: u64,
    pub quota_per_epoch: u64,
    pub threads: usize,
}
impl Default for Config {
    fn default() -> Self {
        Config { mode: Mode::Sharded, repeat: true, k_rule: KRule::FPlusOne, quarantine_blocks: 50, theta: 0.6, eps: 0.05, alpha: 0.9,
                 revoke_after: 3, epoch_len: 100, quota_per_epoch: 1000, threads: 1 }
    }
}

#[derive(Clone, Debug)]
pub struct TrustRec { pub tau: f64, pub quarantine: u64, pub offences: u32, pub revoked: bool }

#[derive(Clone, Debug)]
pub struct Offence { pub height: u64, pub validator: Option<u32>, pub holder: Option<u64>, pub kind: &'static str }

#[derive(Clone, Debug, Default)]
pub struct BlockLog {
    pub height: u64, pub time_ms: i64, pub ntx: usize, pub applied: usize, pub dropped: usize,
    pub fallbacks: usize, pub disputes: usize, pub omissions: usize, pub eligible: usize,
    pub fin_verify_ms: f64,
}

#[derive(Clone, Debug, Default)]
pub struct Counters { pub applied: u64, pub dropped: u64, pub verifications: u64, pub verify_ms: f64, pub fallbacks: u64, pub disputes: u64,
                      pub requests_logged: u64, pub requests_denied: u64, pub evidence_accepted: u64, pub evidence_rejected: u64 }

#[derive(Clone, Copy)]
pub struct View { pub avail: Ct, pub nonce: u64 }

pub struct State {
    pub reg: Registry,
    pub cfg: Config,
    pub p: std::sync::Arc<Params>,
    pub accounts: HashMap<u32, AccountState>,
    pub height: u64,
    /// Entries of all pending (committed, not yet applied) blocks, in order; used for views and sequencing.
    pub pipeline: Vec<AppTx>,
    pub pipeline_height: u64,
    /// Pending blocks in sharded mode: (height, entries, collected verdicts validator -> index -> verdict).
    /// Block h is applied at FinalizeBlock(h + 2), after its verdicts and their repeats have arrived.
    pub pending: std::collections::VecDeque<(u64, Vec<AppTx>, HashMap<u32, HashMap<u32, u8>>)>,
    /// This validator's own verdicts on the last block it extended a vote for (repeated once).
    pub my_last: Option<(u64, Vec<(u32, u8)>)>,
    pub txstore: HashMap<[u8; 32], (Vec<u8>, u64)>,
    pub requests: HashMap<u64, (DiscRequest, u64)>,
    pub epoch_requests: u64,
    pub trust: Vec<TrustRec>,
    pub elig_snapshot: BTreeMap<u64, Vec<u32>>,
    pub offences: Vec<Offence>,
    pub counters: Counters,
    pub log: Vec<BlockLog>,
    pub cache: HashMap<[u8; 32], bool>,
}

pub fn view_key(txid: &[u8; 32], v: &View) -> [u8; 32] {
    let mut h = Sha512::new(); h.update(txid); h.update(v.nonce.to_le_bytes()); h.update(v.avail.c.compress().as_bytes()); h.update(v.avail.d.compress().as_bytes());
    h.finalize()[..32].try_into().unwrap()
}
pub fn ct_digest(c: &Ct) -> [u8; 32] {
    let mut h = Sha512::new(); h.update(c.c.compress().as_bytes()); h.update(c.d.compress().as_bytes()); h.finalize()[..32].try_into().unwrap()
}

impl State {
    pub fn new(reg: Registry, cfg: Config, p: std::sync::Arc<Params>, accounts: HashMap<u32, AccountState>) -> Self {
        let n = reg.validators.len();
        let mut s = State { reg, cfg, p, accounts, height: 0, pipeline: vec![], pipeline_height: 0, pending: Default::default(), my_last: None, txstore: HashMap::new(), requests: HashMap::new(),
            epoch_requests: 0, trust: vec![TrustRec { tau: 0.8, quarantine: 0, offences: 0, revoked: false }; n], elig_snapshot: BTreeMap::new(),
            offences: vec![], counters: Counters::default(), log: vec![], cache: HashMap::new() };
        let e = s.eligible(); s.elig_snapshot.insert(1, e);
        s
    }
    pub fn eligible(&self) -> Vec<u32> { (0..self.trust.len() as u32).filter(|&i| { let t = &self.trust[i as usize]; !t.revoked && t.quarantine == 0 }).collect() }
    fn elig_for(&self, h: u64) -> Vec<u32> {
        self.elig_snapshot.range(..=h).next_back().map(|(_, v)| v.clone()).unwrap_or_else(|| self.eligible())
    }
    pub fn k_for(&self, n: usize) -> usize {
        let f = n.saturating_sub(1) / 3;
        match self.cfg.k_rule { KRule::FPlusOne => f + 1, KRule::TwoFPlusOne => 2 * f + 1, KRule::All => n }.min(n).max(1)
    }
    /// The k eligible validators assigned to verify transfer `txid` of block `h`.
    pub fn assigned(&self, h: u64, txid: &[u8; 32]) -> Vec<u32> {
        let elig = self.elig_for(h);
        let k = self.k_for(elig.len());
        let mut ranked: Vec<([u8; 32], u32)> = elig.iter().map(|&v| {
            let mut x = Sha512::new(); x.update(self.reg.chain.as_bytes()); x.update(h.to_le_bytes()); x.update(txid); x.update(v.to_le_bytes());
            (x.finalize()[..32].try_into().unwrap(), v)
        }).collect();
        ranked.sort();
        ranked.into_iter().take(k).map(|x| x.1).collect()
    }

    /// Sender views for every entry of `txs`, starting from committed state, optionally after the
    /// pipelined (not yet applied) block, and assuming each earlier entry is applied.
    pub fn views(&self, with_pipeline: bool, txs: &[AppTx]) -> Vec<Option<View>> {
        let mut cur: HashMap<u32, (Ct, u64, Ct)> = HashMap::new();
        let get = |cur: &mut HashMap<u32, (Ct, u64, Ct)>, id: u32, acc: &HashMap<u32, AccountState>| -> Option<(Ct, u64, Ct)> {
            if let Some(v) = cur.get(&id) { return Some(*v); }
            let a = acc.get(&id)?; let v = (a.avail, a.nonce, a.pending); cur.insert(id, v); Some(v)
        };
        let step = |cur: &mut HashMap<u32, (Ct, u64, Ct)>, t: &AppTx| -> Option<View> {
            match t {
                AppTx::Transfer(tx) => {
                    let (av, n, pe) = get(cur, tx.from, &self.accounts)?;
                    let pre = View { avail: av, nonce: n };
                    if tx.nonce == n + 1 {
                        cur.insert(tx.from, (av.sub(&tx.amount_ct(S)), tx.nonce, pe));
                        if let Some((rav, rn, rpe)) = get(cur, tx.to, &self.accounts) { cur.insert(tx.to, (rav, rn, rpe.add(&tx.amount_ct(R)))); }
                    }
                    Some(pre)
                }
                AppTx::Rollover(r) => {
                    let (av, n, pe) = get(cur, r.account, &self.accounts)?;
                    if r.nonce == n + 1 && ct_digest(&pe) == r.pending_digest { cur.insert(r.account, (av.add(&pe), r.nonce, Ct::zero())); }
                    None
                }
                _ => None,
            }
        };
        if with_pipeline { for t in &self.pipeline { step(&mut cur, t); } }
        txs.iter().map(|t| step(&mut cur, t)).collect()
    }

    fn view_struct<'a>(&'a self, tx: &Tx, v: &View) -> Option<SenderView<'a>> {
        let st = self.accounts.get(&tx.from)?; let pk_r = self.accounts.get(&tx.to)?.pk;
        Some(SenderView { st, avail: v.avail, nonce: v.nonce, pk_r })
    }

    /// Verify a set of (index, transfer, view) jobs in parallel; returns per-index validity.
    pub fn verify_jobs(&mut self, jobs: Vec<(usize, &Tx, View)>) -> Vec<(usize, bool)> {
        let mut out = vec![]; let mut todo = vec![];
        for (i, tx, v) in jobs {
            let key = view_key(&tx.id(), &v);
            if let Some(r) = self.cache.get(&key) { out.push((i, *r)); } else { todo.push((i, tx, v, key)); }
        }
        let t0 = Instant::now();
        let threads = self.cfg.threads.max(1);
        let res: Vec<(usize, bool, [u8; 32])> = {
            let me = &*self;
            let chunks: Vec<Vec<&(usize, &Tx, View, [u8; 32])>> = (0..threads).map(|k| todo.iter().enumerate().filter(|(j, _)| j % threads == k).map(|x| x.1).collect()).collect();
            std::thread::scope(|sc| {
                let hs: Vec<_> = chunks.into_iter().map(|ch| sc.spawn(move || {
                    ch.into_iter().map(|(i, tx, v, key)| {
                        let ok = match me.view_struct(tx, v) { Some(sv) => verify_tx_view(&me.p, &sv, &me.reg.pk_a, tx, None).is_ok(), None => false };
                        (*i, ok, *key)
                    }).collect::<Vec<_>>()
                })).collect();
                hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
            })
        };
        self.counters.verifications += res.len() as u64;
        self.counters.verify_ms += t0.elapsed().as_secs_f64() * 1e3;
        if self.cache.len() > 200_000 { self.cache.clear(); }
        for (i, ok, key) in res { self.cache.insert(key, ok); out.push((i, ok)); }
        out
    }

    fn cheap_ok(&self, t: &AppTx) -> bool {
        match t {
            AppTx::Transfer(tx) => match self.accounts.get(&tx.from) { Some(st) => self.accounts.contains_key(&tx.to) && st.vk.verify(&tx.body_hash(), &tx.sig).is_ok(), None => false },
            AppTx::Rollover(r) => match self.accounts.get(&r.account) { Some(st) => st.vk.verify(&Rollover::body(r.account, r.nonce, &r.pending_digest), &r.sig).is_ok(), None => false },
            AppTx::Request(q) => q.verify(&self.reg.regulator_vk),
            AppTx::ShareEvidence { .. } => true,
            AppTx::Verdicts { .. } => false, // only a proposer may add these
        }
    }

    /// Mempool admission: decoding and signatures only.
    pub fn check_tx(&self, b: &[u8]) -> Result<(), &'static str> {
        let t = AppTx::from_bytes(b)?;
        if !self.cheap_ok(&t) { return Err("signature or unknown account"); }
        if let AppTx::Transfer(tx) = &t { if tx.nonce <= self.accounts[&tx.from].nonce { return Err("stale nonce"); } }
        Ok(())
    }

    /// Block building. Full mode: the proposer drops transfers that fail Algorithm 2.
    /// Sharded mode: the proposer only orders and sequences, and puts the verdicts of the previous
    /// height first.
    pub fn prepare(&mut self, height: u64, mempool: Vec<Vec<u8>>, max_bytes: usize, exts: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = vec![]; let mut size = 0usize;
        if self.cfg.mode == Mode::Sharded && height > 1 {
            let keys: Vec<VerifyingKey> = self.reg.validators.iter().map(|v| v.verdict_vk).collect();
            let good: Vec<Vec<u8>> = exts.into_iter().filter(|e| VerdictExt::open(e, &self.reg.chain, &keys).map(|x| x.height == height - 1).unwrap_or(false)).collect();
            let b = AppTx::Verdicts { height: height - 1, exts: good }.to_bytes(); size += b.len(); out.push(b);
        }
        let mut cand: Vec<AppTx> = vec![];
        for b in mempool { if let Ok(t) = AppTx::from_bytes(&b) { if !matches!(t, AppTx::Verdicts { .. }) && self.cheap_ok(&t) { cand.push(t); } } }
        // Sequence: keep only entries whose nonce follows the (pipelined) state, in mempool order.
        let mut next: HashMap<u32, u64> = self.accounts.iter().map(|(k, a)| (*k, a.nonce)).collect();
        if self.cfg.mode == Mode::Sharded {
            for t in &self.pipeline { match t { AppTx::Transfer(tx) => { let e = next.get_mut(&tx.from).unwrap(); if tx.nonce == *e + 1 { *e = tx.nonce; } }
                AppTx::Rollover(r) => { let e = next.get_mut(&r.account).unwrap(); if r.nonce == *e + 1 { *e = r.nonce; } } _ => {} } }
        }
        let mut kept: Vec<AppTx> = vec![];
        for t in cand {
            let ok = match &t {
                AppTx::Transfer(tx) => { let e = next.get_mut(&tx.from).unwrap(); if tx.nonce == *e + 1 { *e = tx.nonce; true } else { false } }
                AppTx::Rollover(r) => { let e = next.get_mut(&r.account).unwrap(); if r.nonce == *e + 1 { *e = r.nonce; true } else { false } }
                _ => true };
            if ok { kept.push(t); }
            if kept.len() >= 4000 { break; }
        }
        if self.cfg.mode == Mode::Full {
            let views = self.views(false, &kept);
            let jobs: Vec<(usize, &Tx, View)> = kept.iter().enumerate().filter_map(|(i, t)| match t { AppTx::Transfer(tx) => views[i].map(|v| (i, &**tx, v)), _ => None }).collect();
            let bad: std::collections::HashSet<usize> = { let jobs: Vec<(usize, Tx, View)> = jobs.into_iter().map(|(i, t, v)| (i, t.clone(), v)).collect();
                let refs = jobs.iter().map(|(i, t, v)| (*i, t, *v)).collect(); self.verify_jobs(refs).into_iter().filter(|x| !x.1).map(|x| x.0).collect() };
            // Drop invalid transfers and any later entry of the same sender, then re-sequence.
            let mut dropped_from: std::collections::HashSet<u32> = Default::default();
            kept = kept.into_iter().enumerate().filter(|(i, t)| {
                let from = match t { AppTx::Transfer(tx) => Some(tx.from), AppTx::Rollover(r) => Some(r.account), _ => None };
                if let Some(f) = from { if dropped_from.contains(&f) { return false; } if bad.contains(i) { dropped_from.insert(f); return false; } }
                true
            }).map(|x| x.1).collect();
        }
        for t in kept { let b = t.to_bytes(); if size + b.len() > max_bytes { break; } size += b.len(); out.push(b); }
        out
    }

    /// Full mode: accept a proposal only if every transfer passes Algorithm 2 in order.
    pub fn process_full(&mut self, txs: &[Vec<u8>]) -> bool {
        let mut parsed = vec![];
        for b in txs { match AppTx::from_bytes(b) { Ok(AppTx::Verdicts { .. }) | Err(_) => return false, Ok(t) => { if !self.cheap_ok(&t) { return false; } parsed.push(t) } } }
        let views = self.views(false, &parsed);
        let mut jobs = vec![];
        for (i, t) in parsed.iter().enumerate() { if let AppTx::Transfer(tx) = t { match views[i] { Some(v) => jobs.push((i, &**tx, v)), None => return false } } }
        let owned: Vec<(usize, Tx, View)> = jobs.into_iter().map(|(i, t, v)| (i, t.clone(), v)).collect();
        let refs = owned.iter().map(|(i, t, v)| (*i, t, *v)).collect();
        self.verify_jobs(refs).into_iter().all(|x| x.1)
    }

    /// Plain mode: decoding, signatures and nonce sequencing only (no proof verification).
    pub fn process_plain(&self, txs: &[Vec<u8>]) -> bool {
        let mut parsed = vec![];
        for b in txs { match AppTx::from_bytes(b) { Ok(AppTx::Verdicts { .. }) | Err(_) => return false, Ok(t) => { if !self.cheap_ok(&t) { return false; } parsed.push(t) } } }
        let views = self.views(false, &parsed);
        parsed.iter().zip(views).all(|(t, v)| match t { AppTx::Transfer(tx) => v.map(|v| v.nonce + 1 == tx.nonce).unwrap_or(false), _ => true })
    }

    /// Sharded mode: structural checks only (decoding, signatures, sequencing, verdict signatures).
    pub fn process_sharded(&self, height: u64, txs: &[Vec<u8>]) -> bool {
        let keys: Vec<VerifyingKey> = self.reg.validators.iter().map(|v| v.verdict_vk).collect();
        let mut parsed = vec![];
        for (j, b) in txs.iter().enumerate() {
            match AppTx::from_bytes(b) {
                Err(_) => return false,
                Ok(AppTx::Verdicts { height: h, exts }) => {
                    if j != 0 || h + 1 != height { return false; }
                    let mut seen = std::collections::HashSet::new();
                    for e in &exts { match VerdictExt::open(e, &self.reg.chain, &keys) { Ok(x) if x.height == h && seen.insert(x.validator) => {}, _ => return false } }
                }
                Ok(t) => { if !self.cheap_ok(&t) { return false; } parsed.push(t); }
            }
        }
        let views = self.views(true, &parsed);
        parsed.iter().zip(views).all(|(t, v)| match t { AppTx::Transfer(tx) => v.map(|v| v.nonce + 1 == tx.nonce).unwrap_or(false), _ => true })
    }

    /// Sharded mode: produce this validator's signed verdicts on its assigned transfers of block `height`.
    pub fn extend_vote(&mut self, height: u64, txs: &[Vec<u8>], me: u32, sk: &ed25519_dalek::SigningKey, behaviour: Behaviour) -> Vec<u8> {
        let parsed: Vec<Option<AppTx>> = txs.iter().map(|b| AppTx::from_bytes(b).ok()).collect();
        let entries: Vec<AppTx> = parsed.iter().flatten().filter(|t| !matches!(t, AppTx::Verdicts { .. })).cloned().collect();
        let views = self.views(true, &entries);
        let mut mine: Vec<(usize, Tx, View)> = vec![];
        for (i, t) in entries.iter().enumerate() {
            if let AppTx::Transfer(tx) = t { if self.assigned(height, &tx.id()).contains(&me) { if let Some(v) = views[i] { mine.push((i, (**tx).clone(), v)); } } }
        }
        let behaviour = match behaviour { Behaviour::LazyAfter(h0) => if height >= h0 { Behaviour::Lazy } else { Behaviour::Honest }, b => b };
        let verdicts: Vec<(u32, u8)> = match behaviour {
            Behaviour::LazyAfter(_) => unreachable!(),
            Behaviour::Withhold => { let refs = mine.iter().map(|(i, t, v)| (*i, t, *v)).collect(); self.verify_jobs(refs).into_iter().map(|(i, ok)| (i as u32, if ok { VALID } else { INVALID })).collect() }
            Behaviour::Honest => { let refs = mine.iter().map(|(i, t, v)| (*i, t, *v)).collect(); self.verify_jobs(refs).into_iter().map(|(i, ok)| (i as u32, if ok { VALID } else { INVALID })).collect() }
            Behaviour::Lazy => mine.iter().map(|(i, _, _)| (*i as u32, VALID)).collect(),
            Behaviour::FalseAccuser(p) => { let refs = mine.iter().map(|(i, t, v)| (*i, t, *v)).collect();
                self.verify_jobs(refs).into_iter().map(|(i, ok)| { let lie = rand::random::<f64>() < p; (i as u32, if ok && !lie { VALID } else { INVALID }) }).collect() }
        };
        let prev = match &self.my_last { Some((h, v)) if self.cfg.repeat && *h + 1 == height => v.clone(), _ => vec![] };
        self.my_last = Some((height, verdicts.clone()));
        VerdictExt { height, validator: me, verdicts, prev }.sign(&self.reg.chain, sk)
    }

    fn offence(&mut self, v: Option<u32>, holder: Option<u64>, kind: &'static str, proven: &mut Vec<u32>) {
        self.offences.push(Offence { height: self.height, validator: v, holder, kind });
        if let Some(v) = v { if !proven.contains(&v) { proven.push(v); } }
    }

    /// FinalizeBlock. `misbehaviour` lists validator indices with duplicate-vote evidence (E1) and
    /// `signed` the validators whose precommit is in the last commit. Returns (validator index, new power) updates.
    pub fn finalize(&mut self, height: u64, time_ms: i64, txs: &[Vec<u8>], misbehaviour: &[u32], signed: &[u32]) -> Vec<(u32, i64)> {
        self.height = height;
        let before = self.eligible();
        let mut proven: Vec<u32> = vec![];
        let mut accuracy: HashMap<u32, (u32, u32)> = HashMap::new();
        let mut omitted: HashMap<u32, u32> = HashMap::new();
        let mut leak: Vec<u32> = vec![];
        for &v in misbehaviour { self.offence(Some(v), None, "E1 duplicate vote", &mut proven); }
        let mut lg = BlockLog { height, time_ms, ntx: 0, ..Default::default() };
        let parsed: Vec<AppTx> = txs.iter().filter_map(|b| AppTx::from_bytes(b).ok()).collect();
        let tf0 = Instant::now();
        let vm0 = self.counters.verify_ms;
        // 1. Collect the verdicts carried by this block and resolve the pending block of height - 2.
        let mut to_resolve: Option<(u64, Vec<AppTx>, HashMap<u32, HashMap<u32, u8>>)> = None;
        if self.cfg.mode == Mode::Sharded {
            let keys: Vec<VerifyingKey> = self.reg.validators.iter().map(|v| v.verdict_vk).collect();
            for t in &parsed { if let AppTx::Verdicts { height: hv, exts } = t {
                for e in exts { if let Ok(x) = VerdictExt::open(e, &self.reg.chain, &keys) { if x.height == *hv {
                    for (hh, list) in [(*hv, &x.verdicts), (hv.saturating_sub(1), &x.prev)] {
                        if let Some(p) = self.pending.iter_mut().find(|p| p.0 == hh) {
                            let m = p.2.entry(x.validator).or_default();
                            for (i, v) in list { let e = m.entry(*i).or_insert(*v); if *e != *v { *e = 2; } }
                        }
                    }
                } } }
            } }
            if self.pending.front().map(|p| p.0 + 2 <= height).unwrap_or(false) { to_resolve = self.pending.pop_front(); }
        }
        if let Some((ph, pipe, ext)) = to_resolve {
            // Decide which transfers need a local verification, then verify those in parallel.
            let mut plan: Vec<(usize, Vec<u32>, bool)> = vec![]; // (index, assigned, needs_local)
            for (i, t) in pipe.iter().enumerate() {
                if let AppTx::Transfer(tx) = t {
                    let a = self.assigned(ph, &tx.id());
                    let all_valid = a.iter().all(|v| ext.get(v).and_then(|m| m.get(&(i as u32))) == Some(&VALID));
                    if !all_valid && std::env::var("PPTV_DEBUG").is_ok() {
                        let why: Vec<String> = a.iter().map(|v| format!("{}:{:?}", v, ext.get(v).map(|m| m.get(&(i as u32)).copied()))).collect();
                        eprintln!("fallback h={} ph={} idx={} have={:?} why={:?}", height, ph, i, ext.keys().collect::<Vec<_>>(), why);
                    }
                    plan.push((i, a, !all_valid));
                }
            }
            // Sequential application; local verification is done on the committed view at that point.
            let mut idx = 0;
            for (i, t) in pipe.iter().enumerate() {
                match t {
                    AppTx::Transfer(tx) => {
                        let (_, ref a, needs) = plan[idx]; idx += 1;
                        let st = &self.accounts[&tx.from];
                        if tx.nonce != st.nonce + 1 { lg.dropped += 1; self.counters.dropped += 1; continue; }
                        let ok = if !needs { true } else {
                            lg.fallbacks += 1; self.counters.fallbacks += 1;
                            let v = View { avail: st.avail, nonce: st.nonce };
                            let truth = self.verify_jobs(vec![(i, &**tx, v)])[0].1;
                            let mut disputed = false;
                            for v in a {
                                match ext.get(v) {
                                    None => {}
                                    Some(m) => match m.get(&(i as u32)) {
                                        None => { *omitted.entry(*v).or_default() += 1; }
                                        Some(&verdict) => {
                                            let e = accuracy.entry(*v).or_default(); e.1 += 1;
                                            if verdict != VALID { disputed = true; }
                                            if verdict != 2 && (verdict == VALID) == truth { e.0 += 1; }
                                            else if !truth { self.offence(Some(*v), None, "E2 signed VALID on invalid transfer", &mut proven); }
                                            else { self.offence(Some(*v), None, "E4 signed INVALID on valid transfer", &mut proven); }
                                        }
                                    },
                                }
                            }
                            if disputed { lg.disputes += 1; self.counters.disputes += 1; }
                            truth
                        };
                        if ok { apply_tx(&mut self.accounts, tx); self.txstore.insert(tx.id(), (tx.to_bytes(), height)); lg.applied += 1; self.counters.applied += 1; }
                        else { lg.dropped += 1; self.counters.dropped += 1; }
                    }
                    AppTx::Rollover(r) => self.apply_rollover(r),
                    _ => {}
                }
            }
        }
        // 2. Entries of this block.
        let mut new_pipe = vec![];
        for t in parsed {
            match t {
                AppTx::Verdicts { .. } => {}
                AppTx::Transfer(tx) => {
                    lg.ntx += 1;
                    if self.cfg.mode == Mode::Sharded { new_pipe.push(AppTx::Transfer(tx)); }
                    else if tx.nonce == self.accounts[&tx.from].nonce + 1 { apply_tx(&mut self.accounts, &tx); self.txstore.insert(tx.id(), (tx.to_bytes(), height)); lg.applied += 1; self.counters.applied += 1; }
                    else { lg.dropped += 1; self.counters.dropped += 1; }
                }
                AppTx::Rollover(r) => { if self.cfg.mode == Mode::Sharded { new_pipe.push(AppTx::Rollover(r)); } else { self.apply_rollover(&r); } }
                AppTx::Request(q) => {
                    let known = self.txstore.contains_key(&q.txid);
                    if q.verify(&self.reg.regulator_vk) && known && !self.requests.contains_key(&q.req_id) && self.epoch_requests < self.cfg.quota_per_epoch {
                        self.epoch_requests += 1; self.counters.requests_logged += 1; self.requests.insert(q.req_id, (q, height));
                    } else { self.counters.requests_denied += 1; }
                }
                AppTx::ShareEvidence { ctx, share } => {
                    let logged = self.requests.get(&ctx.req_id).map(|(q, h)| q.txid == ctx.txid && q.target == ctx.target && *h <= ctx.logged_height).unwrap_or(false);
                    let valid_share = share.idx >= 1 && (share.idx as usize) <= self.reg.holder_vks.len() && self.txstore.get(&ctx.txid)
                        .and_then(|(b, _)| Tx::from_bytes(b).ok()).map(|tx| verify_share(&self.p, &self.reg.holder_vks[(share.idx - 1) as usize], &tx, &ctx, &share)).unwrap_or(false);
                    if valid_share && !logged {
                        self.counters.evidence_accepted += 1;
                        let v = self.reg.holder_validator.get((share.idx - 1) as usize).copied().flatten();
                        if let Some(v) = v { leak.push(v); }
                        self.offence(v, Some(share.idx), "E3 share without a logged request", &mut proven);
                    } else { self.counters.evidence_rejected += 1; }
                }
            }
        }
        if self.cfg.mode == Mode::Sharded {
            self.pending.push_back((height, new_pipe, HashMap::new()));
            self.pipeline = self.pending.iter().flat_map(|p| p.1.iter().cloned()).collect();
            self.pipeline_height = height;
        }
        lg.fin_verify_ms = self.counters.verify_ms - vm0;
        let _ = tf0;
        // 3. Trust update (Algorithm 5). Eligibility changes only on proven evidence.
        for v in 0..self.trust.len() as u32 {
            let tr = &mut self.trust[v as usize];
            if tr.revoked { continue; }
            if tr.quarantine > 0 { tr.quarantine -= 1; }
            else {
                let a = accuracy.get(&v).map(|(ok, n)| *ok as f64 / (*n).max(1) as f64).unwrap_or(1.0);
                let k = if signed.contains(&v) && !omitted.contains_key(&v) { 1.0 } else { 0.0 };
                let pz = if leak.contains(&v) { 0.0 } else { 1.0 };
                let s = 0.5 * a + 0.3 * k + 0.2 * pz;
                tr.tau = self.cfg.alpha * tr.tau + (1.0 - self.cfg.alpha) * s;
            }
            if proven.contains(&v) {
                tr.tau = tr.tau.min(self.cfg.theta - self.cfg.eps); tr.quarantine = self.cfg.quarantine_blocks; tr.offences += 1;
                if tr.offences >= self.cfg.revoke_after { tr.revoked = true; }
            }
        }
        if height % self.cfg.epoch_len == 0 { self.epoch_requests = 0; }
        let after = self.eligible();
        lg.eligible = after.len();
        self.elig_snapshot.insert(height + 1, after.clone());
        while self.elig_snapshot.len() > 8 { let k = *self.elig_snapshot.keys().next().unwrap(); self.elig_snapshot.remove(&k); }
        self.log.push(lg);
        let mut ups = vec![];
        for v in 0..self.trust.len() as u32 {
            let (b, a) = (before.contains(&v), after.contains(&v));
            if b && !a { ups.push((v, 0)); } else if !b && a { ups.push((v, self.reg.validators[v as usize].power)); }
        }
        ups
    }

    fn apply_rollover(&mut self, r: &Rollover) {
        let st = self.accounts.get_mut(&r.account).unwrap();
        if r.nonce == st.nonce + 1 && ct_digest(&st.pending) == r.pending_digest { st.avail = st.avail.add(&st.pending); st.pending = Ct::zero(); st.nonce = r.nonce; }
    }

    pub fn app_hash(&self) -> Vec<u8> {
        let mut h = Sha512::new(); h.update(self.height.to_le_bytes());
        let mut ids: Vec<&u32> = self.accounts.keys().collect(); ids.sort();
        for id in ids { let a = &self.accounts[id]; h.update(id.to_le_bytes()); h.update(ct_digest(&a.avail)); h.update(ct_digest(&a.pending)); h.update(a.nonce.to_le_bytes()); }
        for t in &self.trust { h.update(t.quarantine.to_le_bytes()); h.update(t.offences.to_le_bytes()); h.update([t.revoked as u8]); }
        h.update((self.requests.len() as u64).to_le_bytes()); h.update((self.pipeline.len() as u64).to_le_bytes());
        h.finalize()[..32].to_vec()
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Behaviour { Honest, Lazy, FalseAccuser(f64), LazyAfter(u64), Withhold }
