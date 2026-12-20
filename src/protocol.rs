//! PPTV-RA transaction protocol: creation (Alg. 1), validation (Alg. 2), state update,
//! receiver decryption and t-of-n logged regulatory disclosure (Alg. 4).
use crate::crypto::*;
use crate::wire::{Res, R as Rd, W};
use bulletproofs::RangeProof;
use curve25519_dalek_ng::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek_ng::scalar::Scalar;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use merlin::Transcript;
use rand::rngs::OsRng;
use sha2::{Digest, Sha512};
use std::collections::HashMap;

pub const S: usize = 0; pub const R: usize = 1; pub const A: usize = 2;

pub struct Bank { pub id: u32, pub enc: KeyPair, pub sig: SigningKey, pub balance: u64, pub nonce: u64 }
impl Bank {
    pub fn new(p: &Params, id: u32, balance: u64) -> Self {
        Bank { id, enc: KeyPair::new(p), sig: SigningKey::generate(&mut OsRng), balance, nonce: 0 }
    }
}

#[derive(Clone)]
pub struct AccountState { pub pk: RistrettoPoint, pub vk: VerifyingKey, pub avail: Ct, pub pending: Ct, pub nonce: u64 }

/// Faults injected by tests, attackers and canary probes. Each one makes exactly one check of
/// Algorithm 2 fail while the record stays well formed and correctly signed.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Fault { None, FalseBalance(u64), BadRegulatorHandle, BadBalanceHandle, ForeignRangeProof }

#[derive(Clone)]
pub struct Tx {
    pub from: u32, pub to: u32, pub nonce: u64,
    pub c: [RistrettoPoint; 2],          // limb commitments
    pub d: [[RistrettoPoint; 2]; 3],     // decryption handles [role][limb]
    pub vp: [ValidityProof; 2],
    pub ch: [RistrettoPoint; 2],         // fresh commitments to remaining balance limbs
    pub bd: [RistrettoPoint; 2],         // regulator handles on the remaining-balance limbs
    pub vbp: [ValidityProof; 2],         // validity of the regulator balance handles
    pub bp: BalanceProof,
    pub rp: RangeProof,
    pub sig: Signature,
}

fn put_vp(w: &mut W, v: &ValidityProof) { w.pt(&v.tc).u8(v.tj.len() as u8); for t in &v.tj { w.pt(t); } w.sc(&v.za).sc(&v.zr); }
fn get_vp(r: &mut Rd) -> Res<ValidityProof> {
    let tc = r.pt()?; let n = r.u8()? as usize; if n > 3 { return Err("vp"); }
    let mut tj = vec![]; for _ in 0..n { tj.push(r.pt()?); }
    Ok(ValidityProof { tc, tj, za: r.sc()?, zr: r.sc()? })
}

impl Tx {
    fn body(&self) -> W {
        let mut w = W::new();
        w.u32(self.from).u32(self.to).u64(self.nonce);
        for x in self.c.iter().chain(self.d.iter().flatten()) { w.pt(x); }
        for v in &self.vp { put_vp(&mut w, v); }
        for x in self.ch.iter().chain(self.bd.iter()) { w.pt(x); }
        for v in &self.vbp { put_vp(&mut w, v); }
        for t in [&self.bp.t1, &self.bp.t2, &self.bp.t3, &self.bp.t4] { w.pt(t); }
        for z in &self.bp.z { w.sc(z); }
        w.bytes(&self.rp.to_bytes());
        w
    }
    pub fn body_hash(&self) -> [u8; 64] { Sha512::digest(&self.body().b).into() }
    pub fn to_bytes(&self) -> Vec<u8> { let mut w = self.body(); w.raw(&self.sig.to_bytes()); w.b }
    pub fn from_bytes(b: &[u8]) -> Res<Tx> { let mut r = Rd::new(b); let t = Self::read(&mut r)?; if !r.done() { return Err("trailing"); } Ok(t) }
    pub fn read(r: &mut Rd) -> Res<Tx> {
        let (from, to, nonce) = (r.u32()?, r.u32()?, r.u64()?);
        let c = [r.pt()?, r.pt()?];
        let mut d = [[RistrettoPoint::default(); 2]; 3];
        for j in 0..3 { for l in 0..2 { d[j][l] = r.pt()?; } }
        let vp = [get_vp(r)?, get_vp(r)?];
        let ch = [r.pt()?, r.pt()?]; let bd = [r.pt()?, r.pt()?];
        let vbp = [get_vp(r)?, get_vp(r)?];
        let (t1, t2, t3, t4) = (r.pt()?, r.pt()?, r.pt()?, r.pt()?);
        let mut z = [Scalar::zero(); 5]; for i in 0..5 { z[i] = r.sc()?; }
        let rp = RangeProof::from_bytes(r.bytes()?).map_err(|_| "range bytes")?;
        let sig = Signature::from_bytes(r.raw(64)?.try_into().unwrap());
        Ok(Tx { from, to, nonce, c, d, vp, ch, bd, vbp, bp: BalanceProof { t1, t2, t3, t4, z }, rp, sig })
    }
    pub fn size_bytes(&self) -> usize { self.to_bytes().len() }
    pub fn id(&self) -> [u8; 32] { let h = self.body_hash(); h[..32].try_into().unwrap() }
    pub fn amount_ct(&self, role: usize) -> Ct { Ct { c: combine(&self.c[0], &self.c[1]), d: combine(&self.d[role][0], &self.d[role][1]) } }
}

fn tx_transcript(from: u32, to: u32, nonce: u64) -> Transcript {
    let mut t = Transcript::new(b"PPTV-RA/tx/v2");
    t.append_u64(b"from", from as u64); t.append_u64(b"to", to as u64); t.append_u64(b"nonce", nonce); t
}

/// Algorithm 1: sender-side construction against the sender's current (or pipelined) state.
pub fn create_tx(p: &Params, s: &Bank, avail: &Ct, nonce_prev: u64, pk_s: &RistrettoPoint, pk_r: &RistrettoPoint, pk_a: &RistrettoPoint,
                 to: u32, amount: u64, fault: Fault) -> Tx {
    let a = limbs(amount);
    let r = [Scalar::random(&mut OsRng), Scalar::random(&mut OsRng)];
    let c = [Scalar::from(a[0]) * p.g() + r[0] * p.h(), Scalar::from(a[1]) * p.g() + r[1] * p.h()];
    let pks = [*pk_s, *pk_r, *pk_a];
    let mut d = [[RistrettoPoint::default(); 2]; 3];
    for j in 0..3 { for l in 0..2 { d[j][l] = r[l] * pks[j]; } }
    if fault == Fault::BadRegulatorHandle { d[A][0] = Scalar::random(&mut OsRng) * pk_a; }
    let nonce = nonce_prev + 1;
    let mut t = tx_transcript(s.id, to, nonce);
    let vp = [0, 1].map(|l| prove_validity(p, &mut t, a[l], &r[l], &c[l], &pks, &[d[0][l], d[1][l], d[2][l]]));
    let amt = Ct { c: combine(&c[0], &c[1]), d: combine(&d[S][0], &d[S][1]) };
    let new_bal = avail.sub(&amt);
    let b = match fault { Fault::FalseBalance(x) => x, _ => s.balance.wrapping_sub(amount) };
    let bl = limbs(b);
    let rho = [Scalar::random(&mut OsRng), Scalar::random(&mut OsRng)];
    let ch = [Scalar::from(bl[0]) * p.g() + rho[0] * p.h(), Scalar::from(bl[1]) * p.g() + rho[1] * p.h()];
    let mut bd = [rho[0] * pk_a, rho[1] * pk_a];
    if fault == Fault::BadBalanceHandle { bd[1] = Scalar::random(&mut OsRng) * pk_a; }
    let vbp = [0, 1].map(|l| prove_validity(p, &mut t, bl[l], &rho[l], &ch[l], &[*pk_a], &[bd[l]]));
    let bp = prove_balance(p, &mut t, &s.enc.sk, pk_s, &new_bal, b, &rho, &ch);
    let rp = if fault == Fault::ForeignRangeProof {
        let mut t2 = Transcript::new(b"foreign");
        prove_range(p, &mut t2, &[a[0], a[1], bl[0], bl[1]], &[r[0], r[1], Scalar::random(&mut OsRng), rho[1]]).0
    } else { prove_range(p, &mut t, &[a[0], a[1], bl[0], bl[1]], &[r[0], r[1], rho[0], rho[1]]).0 };
    let mut tx = Tx { from: s.id, to, nonce, c, d, vp, ch, bd, vbp, bp, rp, sig: Signature::from_bytes(&[0u8; 64]) };
    tx.sig = s.sig.sign(&tx.body_hash());
    tx
}

#[derive(Default, Clone, Copy, Debug)]
pub struct VerifyTiming { pub sig_us: f64, pub valid_us: f64, pub bal_us: f64, pub range_us: f64 }

/// The ledger view a validator checks a transfer against: the sender's (possibly pipelined) state.
pub struct SenderView<'a> { pub st: &'a AccountState, pub avail: Ct, pub nonce: u64, pub pk_r: RistrettoPoint }

/// Algorithm 2: validator-side check. Returns Ok(()) or the failed predicate. No plaintext is read.
pub fn verify_tx_view(p: &Params, v: &SenderView, pk_a: &RistrettoPoint, tx: &Tx, tm: Option<&mut VerifyTiming>) -> Result<(), &'static str> {
    use std::time::Instant;
    if tx.nonce != v.nonce + 1 { return Err("nonce"); }
    let t0 = Instant::now();
    v.st.vk.verify(&tx.body_hash(), &tx.sig).map_err(|_| "signature")?;
    let t1 = Instant::now();
    let pks = [v.st.pk, v.pk_r, *pk_a];
    let mut t = tx_transcript(tx.from, tx.to, tx.nonce);
    for l in 0..2 {
        if !verify_validity(p, &mut t, &tx.vp[l], &tx.c[l], &pks, &[tx.d[0][l], tx.d[1][l], tx.d[2][l]]) { return Err("validity"); }
    }
    for l in 0..2 {
        if !verify_validity(p, &mut t, &tx.vbp[l], &tx.ch[l], &[*pk_a], &[tx.bd[l]]) { return Err("balance-handle"); }
    }
    let t2 = Instant::now();
    let new_bal = v.avail.sub(&tx.amount_ct(S));
    if !verify_balance(p, &mut t, &tx.bp, &v.st.pk, &new_bal, &tx.ch) { return Err("balance"); }
    let t3 = Instant::now();
    let cs: [CompressedRistretto; 4] = [tx.c[0].compress(), tx.c[1].compress(), tx.ch[0].compress(), tx.ch[1].compress()];
    if !verify_range(p, &mut t, &tx.rp, &cs) { return Err("range"); }
    let t4 = Instant::now();
    if let Some(m) = tm {
        m.sig_us += (t1 - t0).as_secs_f64() * 1e6; m.valid_us += (t2 - t1).as_secs_f64() * 1e6;
        m.bal_us += (t3 - t2).as_secs_f64() * 1e6; m.range_us += (t4 - t3).as_secs_f64() * 1e6;
    }
    Ok(())
}

/// Convenience wrapper over a committed ledger.
pub fn verify_tx(p: &Params, ledger: &HashMap<u32, AccountState>, pk_a: &RistrettoPoint, tx: &Tx, tm: Option<&mut VerifyTiming>) -> Result<(), &'static str> {
    let st = ledger.get(&tx.from).ok_or("unknown sender")?;
    let pk_r = ledger.get(&tx.to).ok_or("unknown receiver")?.pk;
    verify_tx_view(p, &SenderView { st, avail: st.avail, nonce: st.nonce, pk_r }, pk_a, tx, tm)
}

/// Homomorphic state update after commit: debit sender's available balance, credit receiver's pending.
pub fn apply_tx(ledger: &mut HashMap<u32, AccountState>, tx: &Tx) {
    let amt_s = tx.amount_ct(S); let amt_r = tx.amount_ct(R);
    let s = ledger.get_mut(&tx.from).unwrap(); s.avail = s.avail.sub(&amt_s); s.nonce = tx.nonce;
    let r = ledger.get_mut(&tx.to).unwrap(); r.pending = r.pending.add(&amt_r);
}
/// Owner-signed rollover of pending credits into the available balance (prevents front-running of proofs).
pub fn rollover(ledger: &mut HashMap<u32, AccountState>, id: u32) {
    let s = ledger.get_mut(&id).unwrap(); s.avail = s.avail.add(&s.pending); s.pending = Ct::zero();
}

/// Decrypt one transferred amount with a role key (receiver or single-key auditor).
pub fn decrypt_amount(_p: &Params, bsgs: &Bsgs, tx: &Tx, role: usize, sk: &Scalar) -> Option<u64> {
    let u = sk.invert();
    let mut out = 0u64;
    for l in 0..2 {
        let vg = tx.c[l] - u * tx.d[role][l];
        out += (bsgs.solve(&vg)? as u64) << (32 * l);
    }
    Some(out)
}

// ---------------- t-of-n regulator committee ----------------
/// What a disclosure opens: the transferred amount or the sender's remaining balance after the transfer.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Target { Amount, Balance }
impl Target {
    pub fn code(&self) -> u8 { match self { Target::Amount => 0, Target::Balance => 1 } }
    pub fn from_code(c: u8) -> Res<Self> { match c { 0 => Ok(Target::Amount), 1 => Ok(Target::Balance), _ => Err("target") } }
    pub fn parts(&self, tx: &Tx) -> ([RistrettoPoint; 2], [RistrettoPoint; 2]) {
        match self { Target::Amount => (tx.c, tx.d[A]), Target::Balance => (tx.ch, tx.bd) }
    }
}

pub struct Committee { pub pk_a: RistrettoPoint, pub shares: Vec<(u64, Scalar)>, pub vks: Vec<RistrettoPoint>, pub t: usize }
/// Dealer setup (kept only for comparison): w = sk_A^{-1} is Shamir-shared; pk_A = w^{-1} H.
pub fn committee_setup(p: &Params, n: usize, t: usize) -> Committee {
    let coeffs: Vec<Scalar> = (0..t).map(|_| Scalar::random(&mut OsRng)).collect();
    let w = coeffs[0];
    let shares: Vec<(u64, Scalar)> = (1..=n as u64).map(|i| (i, crate::dkg::poly_eval(&coeffs, &Scalar::from(i)))).collect();
    let vks = shares.iter().map(|(_, s)| s * p.h()).collect();
    Committee { pk_a: w.invert() * p.h(), shares, vks, t }
}

/// Context that every share is bound to: the logged request id, the target record and the height
/// at which the request became final. A share is evidence against its holder if no request with
/// this id was final at that height (E3).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ShareCtx { pub req_id: u64, pub txid: [u8; 32], pub logged_height: u64, pub target: Target }
fn share_transcript(ctx: &ShareCtx, l: usize) -> Transcript {
    let mut t = Transcript::new(b"PPTV-RA/disclose/v2");
    t.append_u64(b"req", ctx.req_id); t.append_message(b"tx", &ctx.txid); t.append_u64(b"height", ctx.logged_height);
    t.append_u64(b"target", ctx.target.code() as u64); t.append_u64(b"limb", l as u64); t
}

#[derive(Clone)]
pub struct Share { pub idx: u64, pub s: [RistrettoPoint; 2], pub pr: [Dleq; 2] }
impl Share {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = W::new(); w.u64(self.idx);
        for l in 0..2 { w.pt(&self.s[l]).pt(&self.pr[l].a1).pt(&self.pr[l].a2).sc(&self.pr[l].z); }
        w.b
    }
    pub fn read(r: &mut Rd) -> Res<Share> {
        let idx = r.u64()?; let mut s = [RistrettoPoint::default(); 2];
        let mut pr = [Dleq { a1: RistrettoPoint::default(), a2: RistrettoPoint::default(), z: Scalar::zero() }, Dleq { a1: RistrettoPoint::default(), a2: RistrettoPoint::default(), z: Scalar::zero() }];
        for l in 0..2 { s[l] = r.pt()?; pr[l] = Dleq { a1: r.pt()?, a2: r.pt()?, z: r.sc()? }; }
        Ok(Share { idx, s, pr })
    }
}

/// A key-share holder's partial decryption. Holders call this only after checking, on their own full
/// node, that the request is final in the audit log (Algorithm 4, line 5).
pub fn partial_decrypt(p: &Params, idx: u64, wi: &Scalar, vk: &RistrettoPoint, tx: &Tx, ctx: &ShareCtx) -> Share {
    let (_, handles) = ctx.target.parts(tx);
    let s = [wi * handles[0], wi * handles[1]];
    let pr = [0, 1].map(|l| { let mut t = share_transcript(ctx, l); prove_dleq(&mut t, wi, &p.h(), vk, &handles[l], &s[l]) });
    Share { idx, s, pr }
}
pub fn verify_share(p: &Params, vk: &RistrettoPoint, tx: &Tx, ctx: &ShareCtx, sh: &Share) -> bool {
    let (_, handles) = ctx.target.parts(tx);
    (0..2).all(|l| { let mut t = share_transcript(ctx, l); verify_dleq(&mut t, &sh.pr[l], &p.h(), vk, &handles[l], &sh.s[l]) })
}
pub fn combine_disclose(p: &Params, bsgs: &Bsgs, vks: &[RistrettoPoint], t: usize, tx: &Tx, ctx: &ShareCtx, shares: &[Share]) -> Result<u64, &'static str> {
    if shares.len() < t { return Err("below threshold"); }
    let sel = &shares[..t];
    for sh in sel { if sh.idx == 0 || sh.idx as usize > vks.len() || !verify_share(p, &vks[(sh.idx - 1) as usize], tx, ctx, sh) { return Err("bad share"); } }
    let xs: Vec<u64> = sel.iter().map(|s| s.idx).collect();
    let lam = crate::dkg::lagrange_at_zero(&xs);
    let (cm, _) = ctx.target.parts(tx);
    let mut out = 0u64;
    for l in 0..2 {
        let rh = msm(&lam, &sel.iter().map(|s| s.s[l]).collect::<Vec<_>>());
        let v = bsgs.solve(&(cm[l] - rh)).ok_or("dlog")?;
        out += (v as u64) << (32 * l);
    }
    Ok(out)
}
