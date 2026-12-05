//! FO-transform KEM with UUID context binding + AES-256-GCM envelope.
//! Byte-compatible with the Python reference `kem5d.py` (v1.1).

use crate::mlwe::{self, Params, PolyVec, Poly, PublicKey, SecretKey, K};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use sha3::digest::{Digest, ExtendableOutput, Update as XofUpdate, XofReader};
use sha3::{Sha3_256, Sha3_512, Shake256};
use std::collections::HashSet;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

pub const DOMAIN: &[u8] = b"Azmara-5D-KEM-v1.1";
pub const MSG_BYTES: usize = 32;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Aead,
    Replay(String),
    Format(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Aead => write!(f, "authentication failed (tampered, wrong key, or wrong msg_id/context)"),
            Error::Replay(id) => write!(f, "replay detected for msg_id {id}"),
            Error::Format(s) => write!(f, "bad format: {s}"),
        }
    }
}
impl std::error::Error for Error {}

fn lp(x: &[u8]) -> [u8; 4] {
    (x.len() as u32).to_be_bytes()
}

pub fn h(parts: &[&[u8]]) -> [u8; 32] {
    let mut d = Sha3_256::new();
    Digest::update(&mut d, DOMAIN);
    for x in parts {
        Digest::update(&mut d, lp(x));
        Digest::update(&mut d, x);
    }
    d.finalize().into()
}

pub fn g(parts: &[&[u8]]) -> ([u8; 32], [u8; 32]) {
    let mut d = Sha3_512::new();
    Digest::update(&mut d, DOMAIN);
    Digest::update(&mut d, b"/G");
    for x in parts {
        Digest::update(&mut d, lp(x));
        Digest::update(&mut d, x);
    }
    let out = d.finalize();
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    a.copy_from_slice(&out[..32]);
    b.copy_from_slice(&out[32..]);
    (a, b)
}

fn j(parts: &[&[u8]]) -> [u8; 32] {
    let mut x = Shake256::default();
    XofUpdate::update(&mut x, DOMAIN);
    XofUpdate::update(&mut x, b"/J");
    for p in parts {
        XofUpdate::update(&mut x, &lp(p));
        XofUpdate::update(&mut x, p);
    }
    let mut out = [0u8; 32];
    x.finalize_xof().read(&mut out);
    out
}

fn push_poly(out: &mut Vec<u8>, p: &Poly) {
    for &c in p {
        out.extend_from_slice(&(c as u16).to_le_bytes());
    }
}

pub fn pk_bytes(pk: &PublicKey) -> Vec<u8> {
    let mut out = pk.rho.to_vec();
    for t in &pk.t {
        push_poly(&mut out, t);
    }
    out
}

pub type Block = (PolyVec, Poly);

pub fn ct_bytes(blocks: &[Block]) -> Vec<u8> {
    let mut out = Vec::new();
    for (u, v) in blocks {
        for x in u {
            push_poly(&mut out, x);
        }
        push_poly(&mut out, v);
    }
    out
}

fn bits_msb(m: &[u8]) -> Vec<u8> {
    m.iter().flat_map(|b| (0..8).rev().map(move |i| (b >> i) & 1)).collect()
}

pub fn pke_enc_msg(pk: &PublicKey, m: &[u8; MSG_BYTES], coins: &[u8], p: &Params) -> Vec<Block> {
    let mut bits = bits_msb(m);
    let pad = (p.n - bits.len() % p.n) % p.n;
    bits.extend(std::iter::repeat(0).take(pad));
    (0..bits.len())
        .step_by(p.n)
        .map(|i| {
            let mut c = coins.to_vec();
            c.extend_from_slice(&(i as u16).to_be_bytes());
            mlwe::encrypt(pk, &bits[i..i + p.n], p, &c)
        })
        .collect()
}

pub fn pke_dec_msg(sk: &SecretKey, blocks: &[Block], p: &Params) -> [u8; MSG_BYTES] {
    let bits: Vec<u8> = blocks.iter().flat_map(|(u, v)| mlwe::decrypt(sk, u, v, p)).collect();
    let mut m = [0u8; MSG_BYTES];
    for (i, b) in bits.iter().take(MSG_BYTES * 8).enumerate() {
        m[i / 8] |= b << (7 - i % 8);
    }
    m
}

pub fn num_blocks(n: usize) -> usize {
    (MSG_BYTES * 8 + n - 1) / n
}

// ---------------------------------------------------------------- KEM

#[derive(Clone)]
pub struct KemSecretKey {
    pub sk: SecretKey,
    pub pk: PublicKey,
    pub h_pk: [u8; 32],
    pub z: [u8; 32],
}

impl Drop for KemSecretKey {
    fn drop(&mut self) {
        self.z.zeroize();
        for s in &mut self.sk.s {
            s.zeroize();
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Encapsulation {
    pub msg_id: String,
    pub context: Vec<u8>,
    pub blocks: Vec<Block>,
}

pub fn kem_keygen(p: &Params) -> (PublicKey, KemSecretKey) {
    let (pk, sk) = mlwe::keygen(p);
    let mut z = [0u8; 32];
    getrandom::getrandom(&mut z).expect("OS randomness");
    let h_pk = h(&[&pk_bytes(&pk)]);
    (pk.clone(), KemSecretKey { sk, pk, h_pk, z })
}

pub fn kem_encaps(pk: &PublicKey, p: &Params, context: &[u8], msg_id: Option<String>) -> (Encapsulation, [u8; 32]) {
    let msg_id = msg_id.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let mut m = [0u8; MSG_BYTES];
    getrandom::getrandom(&mut m).expect("OS randomness");
    let h_pk = h(&[&pk_bytes(pk)]);
    let (k_bar, coins) = g(&[&m, &h_pk, msg_id.as_bytes(), context]);
    let blocks = pke_enc_msg(pk, &m, &coins, p);
    let key = h(&[b"K", &k_bar, &h(&[&ct_bytes(&blocks)]), msg_id.as_bytes(), context]);
    m.zeroize();
    (Encapsulation { msg_id, context: context.to_vec(), blocks }, key)
}

pub fn kem_decaps(ksk: &KemSecretKey, enc: &Encapsulation, p: &Params) -> [u8; 32] {
    let m2 = pke_dec_msg(&ksk.sk, &enc.blocks, p);
    let (k_bar, coins) = g(&[&m2, &ksk.h_pk, enc.msg_id.as_bytes(), &enc.context]);
    let re = ct_bytes(&pke_enc_msg(&ksk.pk, &m2, &coins, p));
    let c = ct_bytes(&enc.blocks);
    let good = h(&[b"K", &k_bar, &h(&[&c]), enc.msg_id.as_bytes(), &enc.context]);
    let bad = j(&[&ksk.z, &c, enc.msg_id.as_bytes(), &enc.context]);
    let ok: bool = (re.len() == c.len()) && bool::from(re.ct_eq(&c));
    // implicit rejection: no error signal, just a pseudorandom key
    if ok { good } else { bad }
}

// ---------------------------------------------------------------- envelope

pub fn aad(msg_id: &str, context: &[u8]) -> Vec<u8> {
    [DOMAIN, b"|", msg_id.as_bytes(), b"|", context].concat()
}

#[derive(Clone, Debug, PartialEq)]
pub struct Sealed {
    pub enc: Encapsulation,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

pub fn seal(pk: &PublicKey, plaintext: &[u8], p: &Params, context: &[u8]) -> Sealed {
    let (enc, mut key) = kem_encaps(pk, p, context, None);
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut nonce).expect("OS randomness");
    let ct = Aes256Gcm::new_from_slice(&key)
        .unwrap()
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: &aad(&enc.msg_id, &enc.context) })
        .expect("AES-GCM encrypt");
    key.zeroize();
    Sealed { enc, nonce, ciphertext: ct }
}

pub fn open(ksk: &KemSecretKey, s: &Sealed, p: &Params) -> Result<Vec<u8>, Error> {
    let mut key = kem_decaps(ksk, &s.enc, p);
    let r = Aes256Gcm::new_from_slice(&key)
        .unwrap()
        .decrypt(Nonce::from_slice(&s.nonce), Payload { msg: &s.ciphertext, aad: &aad(&s.enc.msg_id, &s.enc.context) })
        .map_err(|_| Error::Aead);
    key.zeroize();
    r
}

/// Rejects a msg_id seen before. Back this with a DB/TTL cache in production.
#[derive(Default)]
pub struct ReplayGuard {
    seen: HashSet<String>,
}

impl ReplayGuard {
    pub fn check(&mut self, msg_id: &str) -> Result<(), Error> {
        if !self.seen.insert(msg_id.to_string()) {
            return Err(Error::Replay(msg_id.to_string()));
        }
        Ok(())
    }
}

pub fn open_guarded(ksk: &KemSecretKey, s: &Sealed, p: &Params, guard: &mut ReplayGuard) -> Result<Vec<u8>, Error> {
    let pt = open(ksk, s, p)?;
    guard.check(&s.enc.msg_id)?;
    Ok(pt)
}

#[allow(dead_code)]
fn _assert_k() {
    let _ = K;
}
