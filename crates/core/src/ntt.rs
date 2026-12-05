//! Negacyclic Number Theoretic Transform over Z_q[x]/(x^n + 1), q = 3329.
//!
//! q - 1 = 2^8 * 13, so Z_q has a primitive 256th root of unity (zeta = 17, as in
//! ML-KEM). x^n + 1 splits into m = min(n, 128) factors x^d - psi^e, d = n / m:
//! complete for n <= 128, degree-2 base cases at n = 256.

pub const Q: u32 = 3329;
const ZETA_256: u32 = 17;

#[inline(always)]
pub fn mulq(a: u32, b: u32) -> u32 {
    ((a as u64 * b as u64) % Q as u64) as u32
}

#[inline(always)]
fn addq(a: u32, b: u32) -> u32 {
    let s = a + b;
    if s >= Q { s - Q } else { s }
}

#[inline(always)]
fn subq(a: u32, b: u32) -> u32 {
    if a >= b { a - b } else { a + Q - b }
}

pub fn powq(mut b: u32, mut e: u64) -> u32 {
    let mut r = 1u32;
    b %= Q;
    while e > 0 {
        if e & 1 == 1 {
            r = mulq(r, b);
        }
        b = mulq(b, b);
        e >>= 1;
    }
    r
}

pub fn invq(a: u32) -> u32 {
    powq(a, (Q - 2) as u64)
}

/// Precomputed twiddles for one ring degree n.
#[derive(Clone, Debug)]
pub struct Plan {
    pub n: usize,
    pub m: usize,
    pub d: usize,
    fwd: Vec<Vec<u32>>,
    inv: Vec<Vec<u32>>,
    /// c_t for each final factor x^d - c_t
    final_c: Vec<u32>,
    inv2: u32,
}

impl Plan {
    pub fn new(n: usize) -> Self {
        assert!(n.is_power_of_two() && (4..=256).contains(&n), "n must be a power of two in 4..=256");
        let m = n.min(128);
        let psi = powq(ZETA_256, (256 / (2 * m)) as u64);
        let pw: Vec<u32> = (0..2 * m).map(|i| powq(psi, i as u64)).collect();
        let mut exps = vec![m];
        let mut blen = n;
        let (mut fwd, mut inv) = (Vec::new(), Vec::new());
        while blen > n / m {
            fwd.push(exps.iter().map(|&e| pw[e / 2]).collect::<Vec<_>>());
            inv.push(exps.iter().map(|&e| invq(pw[e / 2])).collect::<Vec<_>>());
            exps = exps
                .iter()
                .flat_map(|&e| [e / 2, (e / 2 + m) % (2 * m)])
                .collect();
            blen /= 2;
        }
        let final_c = exps.iter().map(|&e| pw[e]).collect();
        Plan { n, m, d: n / m, fwd, inv, final_c, inv2: invq(2) }
    }

    pub fn forward(&self, a: &mut [u32]) {
        let mut h = self.n;
        for r in &self.fwd {
            h /= 2;
            for (b, &rb) in r.iter().enumerate() {
                let base = b * 2 * h;
                for i in 0..h {
                    let t = mulq(rb, a[base + h + i]);
                    let lo = a[base + i];
                    a[base + i] = addq(lo, t);
                    a[base + h + i] = subq(lo, t);
                }
            }
        }
    }

    pub fn inverse(&self, a: &mut [u32]) {
        let mut h = self.d;
        for r in self.inv.iter().rev() {
            for (b, &rb) in r.iter().enumerate() {
                let base = b * 2 * h;
                for i in 0..h {
                    let lo = a[base + i];
                    let hi = a[base + h + i];
                    a[base + i] = mulq(addq(lo, hi), self.inv2);
                    a[base + h + i] = mulq(mulq(subq(lo, hi), self.inv2), rb);
                }
            }
            h *= 2;
        }
    }

    /// acc += a * b in the NTT domain.
    pub fn basemul_acc(&self, acc: &mut [u32], a: &[u32], b: &[u32]) {
        let d = self.d;
        if d == 1 {
            for i in 0..self.n {
                acc[i] = addq(acc[i], mulq(a[i], b[i]));
            }
            return;
        }
        for (t, &c) in self.final_c.iter().enumerate() {
            let o = t * d;
            for i in 0..d {
                for j in 0..d {
                    let mut p = mulq(a[o + i], b[o + j]);
                    let k = i + j;
                    if k >= d {
                        p = mulq(p, c);
                    }
                    acc[o + k % d] = addq(acc[o + k % d], p);
                }
            }
        }
    }
}

/// Schoolbook negacyclic multiply (reference for tests).
pub fn mul_schoolbook(a: &[u32], b: &[u32]) -> Vec<u32> {
    let n = a.len();
    let mut out = vec![0u32; n];
    for i in 0..n {
        for j in 0..n {
            let p = mulq(a[i], b[j]);
            let k = i + j;
            if k < n {
                out[k] = addq(out[k], p);
            } else {
                out[k - n] = subq(out[k - n], p);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ntt_matches_schoolbook_all_sizes() {
        let mut seed = 12345u64;
        let mut rnd = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            ((seed >> 33) % Q as u64) as u32
        };
        for n in [4, 8, 16, 32, 64, 128, 256] {
            let plan = Plan::new(n);
            let a: Vec<u32> = (0..n).map(|_| rnd()).collect();
            let b: Vec<u32> = (0..n).map(|_| rnd()).collect();
            let mut ah = a.clone();
            plan.forward(&mut ah);
            let mut rt = ah.clone();
            plan.inverse(&mut rt);
            assert_eq!(rt, a, "round-trip n={n}");
            let mut bh = b.clone();
            plan.forward(&mut bh);
            let mut acc = vec![0u32; n];
            plan.basemul_acc(&mut acc, &ah, &bh);
            plan.inverse(&mut acc);
            assert_eq!(acc, mul_schoolbook(&a, &b), "mul n={n}");
        }
    }
}
