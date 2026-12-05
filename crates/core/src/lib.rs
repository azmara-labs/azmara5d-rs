//! # Azmara-5D (research / challenge scheme)
//!
//! Rank-5 Module-LWE public-key encryption with an FO-transform KEM, per-message
//! UUIDv4 binding and an AES-256-GCM envelope. Byte-compatible with the Python
//! reference implementation (`mlwe5d.py`, `kem5d.py`).
//!
//! **Not for production.** Not audited, and not fully constant-time (the modular
//! reductions use `%`). For real traffic use an audited ML-KEM implementation.

pub mod codec;
pub mod kem;
pub mod mlwe;
pub mod ntt;

pub use codec::{keygen_bytes, open_bytes, seal_bytes, sealed_msg_id};
pub use kem::{kem_decaps, kem_encaps, kem_keygen, open, open_guarded, seal, Error, ReplayGuard};
pub use mlwe::{Params, K};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem::Encapsulation;

    #[test]
    fn kem_and_envelope() {
        for n in [16, 256] {
            let p = Params::new(n);
            let (pk, ksk) = kem_keygen(&p);
            for _ in 0..10 {
                let (e, k) = kem_encaps(&pk, &p, b"ctx", None);
                assert_eq!(kem_decaps(&ksk, &e, &p), k);
            }
            let (e, k) = kem_encaps(&pk, &p, b"ctx", None);
            let mut bad = e.clone();
            bad.blocks[0].1[0] = (bad.blocks[0].1[0] + 1) % ntt::Q;
            assert_ne!(kem_decaps(&ksk, &bad, &p), k, "tamper");
            let swapped = Encapsulation { msg_id: "00000000-0000-4000-8000-000000000000".into(), ..e.clone() };
            assert_ne!(kem_decaps(&ksk, &swapped, &p), k, "uuid swap");

            let s = seal(&pk, b"hello azmara", &p, b"azmara/chat");
            let mut g = ReplayGuard::default();
            assert_eq!(open_guarded(&ksk, &s, &p, &mut g).unwrap(), b"hello azmara");
            assert!(matches!(open_guarded(&ksk, &s, &p, &mut g), Err(Error::Replay(_))));
            let mut relabel = s.clone();
            relabel.enc.context = b"azmara/admin".to_vec();
            assert_eq!(open(&ksk, &relabel, &p), Err(Error::Aead));
        }
    }

    #[test]
    fn byte_api_round_trip() {
        let (pk, sk) = keygen_bytes(256).unwrap();
        let sealed = seal_bytes(&pk, b"bismillah", b"azmara/test").unwrap();
        assert_eq!(open_bytes(&sk, &sealed).unwrap(), b"bismillah");
        assert_eq!(sealed_msg_id(&sealed).unwrap().len(), 36);
        let mut t = sealed.clone();
        let last = t.len() - 1;
        t[last] ^= 1;
        assert_eq!(open_bytes(&sk, &t), Err(Error::Aead));
    }
}
