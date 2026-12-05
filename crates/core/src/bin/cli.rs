//! azmara5d-cli
//!   bench                  time NTT A*s, schoolbook A*s, encaps, decaps, seal/open
//!   py-seal <n> <out.json> keygen + seal a message, written in the Python challenge
//!                          JSON format (public + private) so Python can open it

use azmara5d::kem::{kem_decaps, kem_encaps, kem_keygen, open, seal};
use azmara5d::mlwe::{cbd_random, expand_a, matvec, Params, K};
use azmara5d::ntt::{mul_schoolbook, Q};
use std::hint::black_box;
use std::time::Instant;

fn time<F: FnMut()>(reps: u32, mut f: F) -> f64 {
    f();
    let t = Instant::now();
    for _ in 0..reps {
        f();
    }
    t.elapsed().as_secs_f64() * 1e3 / reps as f64
}

fn bench() {
    println!("Azmara-5D Rust benchmark (release build, single thread)");
    for n in [16usize, 64, 128, 256] {
        let p = Params::new(n);
        let a = expand_a(&[1u8; 32], &p);
        let s: Vec<_> = (0..K).map(|_| cbd_random(n)).collect();
        let reps = 2000;
        let t_ntt = time(reps, || { black_box(matvec(&a, &s, &p, false)); });
        let t_sb = time(reps / 4, || {
            for i in 0..K {
                let mut acc = vec![0u32; n];
                for j in 0..K {
                    let m = mul_schoolbook(&a[i][j], &s[j]);
                    for (x, y) in acc.iter_mut().zip(m) { *x = (*x + y) % Q; }
                }
                black_box(acc);
            }
        });
        println!("  n={n:<4} dim={:<5} A*s schoolbook {:8.4} ms   NTT {:8.4} ms   ({:.1}x)", p.lattice_dim(), t_sb, t_ntt, t_sb / t_ntt);
    }
    let p = Params::new(256);
    let (pk, ksk) = kem_keygen(&p);
    let (e, _) = kem_encaps(&pk, &p, b"bench", None);
    let s = seal(&pk, &[0u8; 1024], &p, b"bench");
    println!("  n=256 keygen {:.3} ms  encaps {:.3} ms  decaps {:.3} ms  seal(1KiB) {:.3} ms  open {:.3} ms",
        time(200, || { black_box(kem_keygen(&p)); }),
        time(500, || { black_box(kem_encaps(&pk, &p, b"bench", None)); }),
        time(500, || { black_box(kem_decaps(&ksk, &e, &p)); }),
        time(500, || { black_box(seal(&pk, &[0u8; 1024], &p, b"bench")); }),
        time(500, || { black_box(open(&ksk, &s, &p).unwrap()); }));
}

fn arr(p: &[u32]) -> String {
    format!("[{}]", p.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(","))
}
fn arrs(v: &[Vec<u32>]) -> String {
    format!("[{}]", v.iter().map(|p| arr(p)).collect::<Vec<_>>().join(","))
}
fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn py_seal(n: usize, out: &str) {
    let p = Params::new(n);
    let (pk, ksk) = kem_keygen(&p);
    let msg = format!("sealed in Rust, n={n}");
    let s = seal(&pk, msg.as_bytes(), &p, b"azmara/rust-to-python");
    let centred: Vec<Vec<i64>> = ksk.sk.s.iter()
        .map(|x| x.iter().map(|&c| if c > Q / 2 { c as i64 - Q as i64 } else { c as i64 }).collect()).collect();
    let blocks = s.enc.blocks.iter()
        .map(|(u, v)| format!("{{\"u\":{},\"v\":{}}}", arrs(u), arr(v))).collect::<Vec<_>>().join(",");
    let json = format!(
        "{{\"n\":{n},\"plaintext\":\"{msg}\",\"public_key\":{{\"rho\":\"{}\",\"t\":{}}},\
\"sealed\":{{\"encapsulation\":{{\"msg_id\":\"{}\",\"context\":\"{}\",\"blocks\":[{blocks}]}},\"nonce\":\"{}\",\"aead_ciphertext\":\"{}\"}},\
\"private\":{{\"s\":{:?},\"z\":\"{}\"}}}}",
        hexs(&pk.rho), arrs(&pk.t), s.enc.msg_id, String::from_utf8_lossy(&s.enc.context),
        hexs(&s.nonce), hexs(&s.ciphertext), centred, hexs(&ksk.z));
    std::fs::write(out, json).unwrap();
    println!("wrote {out} (msg_id {})", s.enc.msg_id);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("bench") => bench(),
        Some("py-seal") => py_seal(args[2].parse().unwrap(), &args[3]),
        _ => eprintln!("usage: azmara5d-cli bench | py-seal <n> <out.json>"),
    }
}
