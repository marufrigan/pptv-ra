//! Genesis registry (CometBFT app_state) and key files shared by the node, the load generator and
//! the audit tools.
use crate::crypto::*;
use crate::protocol::AccountState;
use crate::state::{Registry, ValidatorInfo};
use crate::wire::{hex, unhex};
use curve25519_dalek_ng::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek_ng::scalar::Scalar;
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::{json, Value};
use std::collections::HashMap;

pub fn pt_hex(p: &RistrettoPoint) -> String { hex(p.compress().as_bytes()) }
pub fn hex_pt(s: &str) -> RistrettoPoint { CompressedRistretto::from_slice(&unhex(s).unwrap()).decompress().expect("point") }
pub fn sc_hex(s: &Scalar) -> String { hex(s.as_bytes()) }
pub fn hex_sc(s: &str) -> Scalar { Scalar::from_canonical_bytes(unhex(s).unwrap().try_into().unwrap()).expect("scalar") }
pub fn hex_vk(s: &str) -> VerifyingKey { VerifyingKey::from_bytes(&unhex(s).unwrap().try_into().unwrap()).expect("vk") }
pub fn hex_sk(s: &str) -> SigningKey { SigningKey::from_bytes(&unhex(s).unwrap().try_into().unwrap()) }

pub fn registry_from_json(v: &Value) -> (Registry, HashMap<u32, AccountState>) {
    let validators = v["validators"].as_array().unwrap().iter().map(|x| ValidatorInfo {
        name: x["name"].as_str().unwrap().into(),
        cmt_addr: unhex(x["addr"].as_str().unwrap()).unwrap().try_into().unwrap(),
        cmt_pub: unhex(x["pub"].as_str().unwrap()).unwrap().try_into().unwrap(),
        verdict_vk: hex_vk(x["verdict_vk"].as_str().unwrap()),
        power: x["power"].as_i64().unwrap(),
    }).collect();
    let reg = Registry {
        chain: v["chain"].as_str().unwrap().into(),
        validators,
        pk_a: hex_pt(v["pk_a"].as_str().unwrap()),
        holder_vks: v["holder_vks"].as_array().unwrap().iter().map(|x| hex_pt(x.as_str().unwrap())).collect(),
        t: v["t"].as_u64().unwrap() as usize,
        holder_validator: v["holder_validator"].as_array().unwrap().iter().map(|x| x.as_u64().map(|y| y as u32)).collect(),
        regulator_vk: hex_vk(v["regulator_vk"].as_str().unwrap()),
    };
    let accounts = v["accounts"].as_array().unwrap().iter().map(|a| {
        let id = a["id"].as_u64().unwrap() as u32;
        (id, AccountState { pk: hex_pt(a["pk"].as_str().unwrap()), vk: hex_vk(a["vk"].as_str().unwrap()),
            avail: Ct { c: hex_pt(a["avail_c"].as_str().unwrap()), d: hex_pt(a["avail_d"].as_str().unwrap()) }, pending: Ct::zero(), nonce: 0 })
    }).collect();
    (reg, accounts)
}

pub fn account_json(id: u32, pk: &RistrettoPoint, vk: &VerifyingKey, avail: &Ct) -> Value {
    json!({"id": id, "pk": pt_hex(pk), "vk": hex(vk.as_bytes()), "avail_c": pt_hex(&avail.c), "avail_d": pt_hex(&avail.d)})
}
