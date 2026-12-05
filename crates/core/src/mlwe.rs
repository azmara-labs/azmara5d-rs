//! Rank-5 Module-LWE CPA-PKE. Byte-compatible with the Python reference `mlwe5d.py`.

use crate::ntt::{Plan, Q};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Shake128, Shake256};

pub const K: usize = 5;
pub const ETA: usize = 2;

pub type Poly = Vec<u32>;
pub type PolyVec = Vec<Poly>;

#[derive(Clone, Debug)]
pub struct Params {
    pub n: usize,
    pub plan: Plan,
}

impl Params {
    pub fn new(n: usize) -> Self {
        Params { n, plan: Plan::new(n) }
    }
    pub fn lattice_dim(&self) -> usize {
        K * self.n
    }
}

fn shake128(parts: &[&[u8]], len: usize) -> Vec<u8> {
    let mut h = Shake128::default();
    for p in parts {
        h.update(p);
    }
    let mut out = vec![0u8; len];
    h.finalize_xof().read(&mut out);
    out
}

fn shake256(parts: &[&[u8]], len: usize) -> Vec<u8> {
    let mut h = Shake256::default();
    for p in parts {
        h.update(p);
    }
    let mut out = vec![0u8; len];
    h.finalize_xof().read(&mut out);
    out
}

/// Public matrix A (in normal domain) from a 32-byte seed. Mirrors Python `expand_A`.
pub fn expand_a(rho: &[u8], p: &Params) -> Vec<Vec<Poly>> {
    let n = p.n;
    (0..K)
        .map(|i| {
            (0..K)
                .map(|j| {
                    let ij = [i as u8, j as u8];
                    let mut xof = shake128(&[rho, &ij], n * 8);
                    let mut coeffs = Vec::with_capacity(n);
                    let mut pos = 0;
                    while coeffs.len() < n {
                        if pos + 2 > xof.len() {
                            let l = (xof.len() as u32).to_be_bytes();
                            xof.extend(shake128(&[rho, &ij, &l], n * 4));
                        }
                        let v = (u16::from_le_bytes([xof[pos], xof[pos + 1]]) & 0x0FFF) as u32;
                        pos += 2;
                        if v < Q {
                            coeffs.push(v);
                        }
                    }
                    coeffs
                })
                .collect()
        })
        .collect()
}

fn cbd_from_bytes(raw: &[u8], n: usize) -> Poly {
    (0..n)
        .map(|i| {
            let row = &raw[i * 2 * ETA..(i + 1) * 2 * ETA];
            let a: i32 = row[..ETA].iter().map(|b| (b & 1) as i32).sum();
            let b: i32 = row[ETA..].iter().map(|b| (b & 1) as i32).sum();
            (a - b).rem_euclid(Q as i32) as u32
        })
        .collect()
}

/// Deterministic centred-binomial noise: SHAKE-256(seed || nonce_be16).
pub fn cbd_seeded(seed: &[u8], nonce: u16, n: usize) -> Poly {
    cbd_from_bytes(&shake256(&[seed, &nonce.to_be_bytes()], n * 2 * ETA), n)
}

pub fn cbd_random(n: usize) -> Poly {
    let mut raw = vec![0u8; n * 2 * ETA];
    getrandom::getrandom(&mut raw).expect("OS randomness");
    cbd_from_bytes(&raw, n)
}

fn ntt_vec(v: &PolyVec, p: &Params) -> PolyVec {
    v.iter()
        .map(|x| {
            let mut y = x.clone();
            p.plan.forward(&mut y);
            y
        })
        .collect()
}

fn add_poly(a: &mut Poly, b: &Poly) {
    for (x, y) in a.iter_mut().zip(b) {
        *x = (*x + y) % Q;
    }
}

/// A*s (or A^T*s). Everything enters and leaves in the normal domain.
pub fn matvec(a: &[Vec<Poly>], s: &PolyVec, p: &Params, transpose: bool) -> PolyVec {
    let s_hat = ntt_vec(s, p);
    (0..K)
        .map(|i| {
            let mut acc = vec![0u32; p.n];
            for j in 0..K {
                let mut aij = if transpose { a[j][i].clone() } else { a[i][j].clone() };
                p.plan.forward(&mut aij);
                p.plan.basemul_acc(&mut acc, &aij, &s_hat[j]);
            }
            p.plan.inverse(&mut acc);
            acc
        })
        .collect()
}

pub fn inner(a: &PolyVec, b: &PolyVec, p: &Params) -> Poly {
    let (ah, bh) = (ntt_vec(a, p), ntt_vec(b, p));
    let mut acc = vec![0u32; p.n];
    for j in 0..K {
        p.plan.basemul_acc(&mut acc, &ah[j], &bh[j]);
    }
    p.plan.inverse(&mut acc);
    acc
}

#[derive(Clone, Debug, PartialEq)]
pub struct PublicKey {
    pub rho: [u8; 32],
    pub t: PolyVec,
}

#[derive(Clone, Debug)]
pub struct SecretKey {
    pub s: PolyVec,
}

pub fn keygen(p: &Params) -> (PublicKey, SecretKey) {
    let mut rho = [0u8; 32];
    getrandom::getrandom(&mut rho).expect("OS randomness");
    let a = expand_a(&rho, p);
    let s: PolyVec = (0..K).map(|_| cbd_random(p.n)).collect();
    let e: PolyVec = (0..K).map(|_| cbd_random(p.n)).collect();
    let mut t = matvec(&a, &s, p, false);
    for (ti, ei) in t.iter_mut().zip(&e) {
        add_poly(ti, ei);
    }
    (PublicKey { rho, t }, SecretKey { s })
}

/// One block: encrypt n message bits with deterministic coins.
pub fn encrypt(pk: &PublicKey, bits: &[u8], p: &Params, coins: &[u8]) -> (PolyVec, Poly) {
    let a = expand_a(&pk.rho, p);
    let r: PolyVec = (0..K).map(|i| cbd_seeded(coins, i as u16, p.n)).collect();
    let e1: PolyVec = (0..K).map(|i| cbd_seeded(coins, (K + i) as u16, p.n)).collect();
    let e2 = cbd_seeded(coins, (2 * K) as u16, p.n);
    let mut u = matvec(&a, &r, p, true);
    for (ui, ei) in u.iter_mut().zip(&e1) {
        add_poly(ui, ei);
    }
    let mut v = inner(&pk.t, &r, p);
    add_poly(&mut v, &e2);
    let half = (Q + 1) / 2;
    for (vi, &b) in v.iter_mut().zip(bits) {
        *vi = (*vi + b as u32 * half) % Q;
    }
    (u, v)
}

pub fn decrypt(sk: &SecretKey, u: &PolyVec, v: &Poly, p: &Params) -> Vec<u8> {
    let su = inner(&sk.s, u, p);
    v.iter()
        .zip(&su)
        .map(|(&vi, &si)| {
            let w = (vi + Q - si) % Q;
            (w > Q / 4 && w < 3 * Q / 4) as u8
        })
        .collect()
}

fn centred(x: u32) -> i32 {
    if x > Q / 2 { x as i32 - Q as i32 } else { x as i32 }
}

/// Anyone can check a claimed secret: t - A*s must be small noise.
pub fn verify_secret(pk: &PublicKey, s: &PolyVec, p: &Params) -> bool {
    if s.iter().flatten().any(|&x| centred(x).abs() > ETA as i32) {
        return false;
    }
    let a = expand_a(&pk.rho, p);
    let as_ = matvec(&a, s, p, false);
    pk.t.iter().zip(&as_).all(|(ti, ai)| {
        ti.iter().zip(ai).all(|(&x, &y)| centred((x + Q - y) % Q).abs() <= ETA as i32)
    })
}
