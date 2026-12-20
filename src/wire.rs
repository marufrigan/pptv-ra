//! Compact binary encoding for points, scalars and records (no external serialisation crate).
use curve25519_dalek_ng::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek_ng::scalar::Scalar;

#[derive(Default)]
pub struct W { pub b: Vec<u8> }
impl W {
    pub fn new() -> Self { W { b: Vec::with_capacity(2048) } }
    pub fn u8(&mut self, v: u8) -> &mut Self { self.b.push(v); self }
    pub fn u16(&mut self, v: u16) -> &mut Self { self.b.extend_from_slice(&v.to_le_bytes()); self }
    pub fn u32(&mut self, v: u32) -> &mut Self { self.b.extend_from_slice(&v.to_le_bytes()); self }
    pub fn u64(&mut self, v: u64) -> &mut Self { self.b.extend_from_slice(&v.to_le_bytes()); self }
    pub fn pt(&mut self, p: &RistrettoPoint) -> &mut Self { self.b.extend_from_slice(p.compress().as_bytes()); self }
    pub fn sc(&mut self, s: &Scalar) -> &mut Self { self.b.extend_from_slice(s.as_bytes()); self }
    pub fn raw(&mut self, x: &[u8]) -> &mut Self { self.b.extend_from_slice(x); self }
    pub fn bytes(&mut self, x: &[u8]) -> &mut Self { self.u32(x.len() as u32); self.b.extend_from_slice(x); self }
}

pub struct R<'a> { pub b: &'a [u8], pub i: usize }
pub type Res<T> = Result<T, &'static str>;
impl<'a> R<'a> {
    pub fn new(b: &'a [u8]) -> Self { R { b, i: 0 } }
    fn take(&mut self, n: usize) -> Res<&'a [u8]> {
        if self.i + n > self.b.len() { return Err("truncated"); }
        let s = &self.b[self.i..self.i + n]; self.i += n; Ok(s)
    }
    pub fn u8(&mut self) -> Res<u8> { Ok(self.take(1)?[0]) }
    pub fn u16(&mut self) -> Res<u16> { Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap())) }
    pub fn u32(&mut self) -> Res<u32> { Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap())) }
    pub fn u64(&mut self) -> Res<u64> { Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap())) }
    pub fn pt(&mut self) -> Res<RistrettoPoint> { CompressedRistretto::from_slice(self.take(32)?).decompress().ok_or("bad point") }
    pub fn sc(&mut self) -> Res<Scalar> { Scalar::from_canonical_bytes(self.take(32)?.try_into().unwrap()).ok_or("bad scalar") }
    pub fn raw(&mut self, n: usize) -> Res<&'a [u8]> { self.take(n) }
    pub fn bytes(&mut self) -> Res<&'a [u8]> { let n = self.u32()? as usize; if n > 1 << 24 { return Err("too long"); } self.take(n) }
    pub fn done(&self) -> bool { self.i == self.b.len() }
}

pub fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }
pub fn unhex(s: &str) -> Res<Vec<u8>> {
    if s.len() % 2 != 0 { return Err("odd hex"); }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "bad hex")).collect()
}
