//! Application transactions and the signed verdict carried in each validator's vote extension.
use crate::protocol::{Share, ShareCtx, Target, Tx};
use crate::wire::{Res, R, W};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

/// A logged disclosure request filed by the regulator through the audit contract.
#[derive(Clone, Debug)]
pub struct DiscRequest { pub req_id: u64, pub txid: [u8; 32], pub target: Target, pub purpose: u16, pub sig: Signature }
impl DiscRequest {
    pub fn body(req_id: u64, txid: &[u8; 32], target: Target, purpose: u16) -> Vec<u8> {
        let mut w = W::new(); w.raw(b"PPTV-RA/req").u64(req_id).raw(txid).u8(target.code()).u16(purpose); w.b
    }
    pub fn new(sk: &SigningKey, req_id: u64, txid: [u8; 32], target: Target, purpose: u16) -> Self {
        let sig = sk.sign(&Self::body(req_id, &txid, target, purpose));
        DiscRequest { req_id, txid, target, purpose, sig }
    }
    pub fn verify(&self, vk: &VerifyingKey) -> bool { vk.verify(&Self::body(self.req_id, &self.txid, self.target, self.purpose), &self.sig).is_ok() }
}

/// Owner-signed rollover of pending credits; `pending_digest` names the exact pending ciphertext rolled over.
#[derive(Clone, Debug)]
pub struct Rollover { pub account: u32, pub nonce: u64, pub pending_digest: [u8; 32], pub sig: Signature }
impl Rollover {
    pub fn body(account: u32, nonce: u64, dg: &[u8; 32]) -> Vec<u8> { let mut w = W::new(); w.raw(b"PPTV-RA/roll").u32(account).u64(nonce).raw(dg); w.b }
}

#[derive(Clone)]
pub enum AppTx {
    Transfer(Box<Tx>),
    Rollover(Rollover),
    Request(DiscRequest),
    /// Vote extensions of height `height`, placed in the block by the proposer of `height + 1`.
    Verdicts { height: u64, exts: Vec<Vec<u8>> },
    /// A share that surfaced without a logged request (E3).
    ShareEvidence { ctx: ShareCtx, share: Share },
}

impl AppTx {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = W::new();
        match self {
            AppTx::Transfer(t) => { w.u8(0).raw(&t.to_bytes()); }
            AppTx::Rollover(r) => { w.u8(1).u32(r.account).u64(r.nonce).raw(&r.pending_digest).raw(&r.sig.to_bytes()); }
            AppTx::Request(q) => { w.u8(2).u64(q.req_id).raw(&q.txid).u8(q.target.code()).u16(q.purpose).raw(&q.sig.to_bytes()); }
            AppTx::Verdicts { height, exts } => { w.u8(3).u64(*height).u32(exts.len() as u32); for e in exts { w.bytes(e); } }
            AppTx::ShareEvidence { ctx, share } => { w.u8(4).u64(ctx.req_id).raw(&ctx.txid).u64(ctx.logged_height).u8(ctx.target.code()).raw(&share.to_bytes()); }
        }
        w.b
    }
    pub fn from_bytes(b: &[u8]) -> Res<AppTx> {
        let mut r = R::new(b);
        let t = match r.u8()? {
            0 => AppTx::Transfer(Box::new(Tx::read(&mut r)?)),
            1 => AppTx::Rollover(Rollover { account: r.u32()?, nonce: r.u64()?, pending_digest: r.raw(32)?.try_into().unwrap(), sig: Signature::from_bytes(r.raw(64)?.try_into().unwrap()) }),
            2 => AppTx::Request(DiscRequest { req_id: r.u64()?, txid: r.raw(32)?.try_into().unwrap(), target: Target::from_code(r.u8()?)?, purpose: r.u16()?, sig: Signature::from_bytes(r.raw(64)?.try_into().unwrap()) }),
            3 => { let height = r.u64()?; let n = r.u32()? as usize; if n > 1024 { return Err("too many exts"); }
                   let mut exts = vec![]; for _ in 0..n { exts.push(r.bytes()?.to_vec()); } AppTx::Verdicts { height, exts } }
            4 => { let ctx = ShareCtx { req_id: r.u64()?, txid: r.raw(32)?.try_into().unwrap(), logged_height: r.u64()?, target: Target::from_code(r.u8()?)? };
                   AppTx::ShareEvidence { ctx, share: Share::read(&mut r)? } }
            _ => return Err("unknown tag"),
        };
        if !r.done() { return Err("trailing bytes"); }
        Ok(t)
    }
}

pub const VALID: u8 = 1;
pub const INVALID: u8 = 0;

/// Verdicts of one validator on the transfers of block `height` assigned to it, and a repeat of its
/// verdicts on block `height - 1` (so that a verifier whose precommit missed one commit window is still
/// counted before that block is applied), signed with its
/// registered verdict key. A signed verdict that contradicts a public re-verification is
/// self-verifying evidence (E2 for "valid" on an invalid transfer, E4 for "invalid" on a valid one).
#[derive(Clone, Debug, PartialEq)]
pub struct VerdictExt { pub height: u64, pub validator: u32, pub verdicts: Vec<(u32, u8)>, pub prev: Vec<(u32, u8)> }
impl VerdictExt {
    fn body(&self, chain: &str) -> Vec<u8> {
        let mut w = W::new(); w.raw(b"PPTV-RA/ext").bytes(chain.as_bytes()).u64(self.height).u32(self.validator).u32(self.verdicts.len() as u32);
        for (i, v) in &self.verdicts { w.u32(*i).u8(*v); }
        w.u32(self.prev.len() as u32);
        for (i, v) in &self.prev { w.u32(*i).u8(*v); }
        w.b
    }
    pub fn sign(&self, chain: &str, sk: &SigningKey) -> Vec<u8> {
        let mut b = self.body(chain); let sig = sk.sign(&b); b.extend_from_slice(&sig.to_bytes()); b
    }
    /// Parse and check the signature against the validator's registered key.
    pub fn open(b: &[u8], chain: &str, keys: &[VerifyingKey]) -> Res<VerdictExt> {
        if b.len() < 64 { return Err("short ext"); }
        let (body, sig) = b.split_at(b.len() - 64);
        let mut r = R::new(body);
        if r.raw(11)? != b"PPTV-RA/ext" { return Err("ext tag"); }
        if r.bytes()? != chain.as_bytes() { return Err("ext chain"); }
        let height = r.u64()?; let validator = r.u32()?; let n = r.u32()? as usize;
        if n > 100_000 { return Err("ext size"); }
        let mut verdicts = Vec::with_capacity(n);
        for _ in 0..n { verdicts.push((r.u32()?, r.u8()?)); }
        let m = r.u32()? as usize;
        if m > 100_000 { return Err("ext size"); }
        let mut prev = Vec::with_capacity(m);
        for _ in 0..m { prev.push((r.u32()?, r.u8()?)); }
        if !r.done() { return Err("ext trailing"); }
        let vk = keys.get(validator as usize).ok_or("ext validator")?;
        vk.verify(body, &Signature::from_bytes(sig.try_into().unwrap())).map_err(|_| "ext signature")?;
        Ok(VerdictExt { height, validator, verdicts, prev })
    }
}
