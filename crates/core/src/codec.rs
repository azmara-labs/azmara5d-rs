//! Compact binary encodings used by the WASM / Node / Python bindings.
//!
//! PublicKey : n:u16le | rho[32] | t: K*n u16le
//! SecretKey : n:u16le | s: K*n i8 | z[32] | PublicKey
//! Sealed    : 0x11 | n:u16le | msg_id[36] | ctx_len:u16le | ctx | nonce[12]
//!             | blocks: nb*(K+1)*n u16le | aead_len:u32le | aead

use crate::kem::{h, kem_keygen, num_blocks, pk_bytes, Encapsulation, Error, KemSecretKey, Sealed};
use crate::mlwe::{Params, Poly, PublicKey, SecretKey, K};
use crate::ntt::Q;

const SEALED_VERSION: u8 = 0x11;

struct Rd<'a>(&'a [u8]);

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.0.len() < n {
            return Err(Error::Format("truncated"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn poly(&mut self, n: usize) -> Result<Poly, Error> {
        (0..n)
            .map(|_| {
                let c = self.u16()? as u32;
                if c >= Q { Err(Error::Format("coefficient out of range")) } else { Ok(c) }
            })
            .collect()
    }
}

fn check_n(n: usize) -> Result<Params, Error> {
    if n.is_power_of_two() && (4..=256).contains(&n) {
        Ok(Params::new(n))
    } else {
        Err(Error::Format("unsupported n"))
    }
}

pub fn encode_pk(pk: &PublicKey, n: usize) -> Vec<u8> {
    let mut out = (n as u16).to_le_bytes().to_vec();
    out.extend(pk_bytes(pk));
    out
}

pub fn decode_pk(b: &[u8]) -> Result<(PublicKey, Params), Error> {
    let mut r = Rd(b);
    let p = check_n(r.u16()? as usize)?;
    let rho: [u8; 32] = r.take(32)?.try_into().unwrap();
    let t = (0..K).map(|_| r.poly(p.n)).collect::<Result<_, _>>()?;
    Ok((PublicKey { rho, t }, p))
}

pub fn encode_sk(ksk: &KemSecretKey, n: usize) -> Vec<u8> {
    let mut out = (n as u16).to_le_bytes().to_vec();
    for s in &ksk.sk.s {
        out.extend(s.iter().map(|&c| if c > Q / 2 { (c as i32 - Q as i32) as i8 as u8 } else { c as u8 }));
    }
    out.extend_from_slice(&ksk.z);
    out.extend(encode_pk(&ksk.pk, n));
    out
}

pub fn decode_sk(b: &[u8]) -> Result<(KemSecretKey, Params), Error> {
    let mut r = Rd(b);
    let p = check_n(r.u16()? as usize)?;
    let s = (0..K)
        .map(|_| r.take(p.n).map(|x| x.iter().map(|&c| (c as i8 as i32).rem_euclid(Q as i32) as u32).collect()))
        .collect::<Result<Vec<_>, _>>()?;
    let z: [u8; 32] = r.take(32)?.try_into().unwrap();
    let (pk, _) = decode_pk(r.0)?;
    let h_pk = h(&[&pk_bytes(&pk)]);
    Ok((KemSecretKey { sk: SecretKey { s }, pk, h_pk, z }, p))
}

pub fn keygen_bytes(n: usize) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let p = check_n(n)?;
    let (pk, ksk) = kem_keygen(&p);
    Ok((encode_pk(&pk, n), encode_sk(&ksk, n)))
}

pub fn encode_sealed(s: &Sealed, n: usize) -> Vec<u8> {
    let mut out = vec![SEALED_VERSION];
    out.extend((n as u16).to_le_bytes());
    out.extend(s.enc.msg_id.as_bytes());
    out.extend((s.enc.context.len() as u16).to_le_bytes());
    out.extend(&s.enc.context);
    out.extend(s.nonce);
    out.extend(crate::kem::ct_bytes(&s.enc.blocks));
    out.extend((s.ciphertext.len() as u32).to_le_bytes());
    out.extend(&s.ciphertext);
    out
}

pub fn decode_sealed(b: &[u8]) -> Result<(Sealed, Params), Error> {
    let mut r = Rd(b);
    if r.take(1)?[0] != SEALED_VERSION {
        return Err(Error::Format("unknown version"));
    }
    let p = check_n(r.u16()? as usize)?;
    let msg_id = std::str::from_utf8(r.take(36)?).map_err(|_| Error::Format("msg_id"))?.to_string();
    let cl = r.u16()? as usize;
    let context = r.take(cl)?.to_vec();
    let nonce: [u8; 12] = r.take(12)?.try_into().unwrap();
    let blocks = (0..num_blocks(p.n))
        .map(|_| {
            let u = (0..K).map(|_| r.poly(p.n)).collect::<Result<Vec<_>, _>>()?;
            Ok((u, r.poly(p.n)?))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let al = r.u32()? as usize;
    let ciphertext = r.take(al)?.to_vec();
    Ok((Sealed { enc: Encapsulation { msg_id, context, blocks }, nonce, ciphertext }, p))
}

pub fn seal_bytes(pk: &[u8], plaintext: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
    let (pk, p) = decode_pk(pk)?;
    Ok(encode_sealed(&crate::kem::seal(&pk, plaintext, &p, context), p.n))
}

pub fn open_bytes(sk: &[u8], sealed: &[u8]) -> Result<Vec<u8>, Error> {
    let (ksk, p) = decode_sk(sk)?;
    let (s, p2) = decode_sealed(sealed)?;
    if p.n != p2.n {
        return Err(Error::Format("key/ciphertext size mismatch"));
    }
    crate::kem::open(&ksk, &s, &p)
}

/// msg_id of a sealed message (for app-level replay checks without decrypting).
pub fn sealed_msg_id(sealed: &[u8]) -> Result<String, Error> {
    Ok(decode_sealed(sealed)?.0.enc.msg_id)
}
