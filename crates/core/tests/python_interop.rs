//! Cross-implementation test: Rust must open every flag sealed by the Python
//! reference (needs the private keys), and verify every published secret.
//! Set AZMARA_CHALLENGE_DIR to the Python repo (containing challenges/ and private/).

use azmara5d::kem::{h, open, pk_bytes, Encapsulation, KemSecretKey, Sealed};
use azmara5d::mlwe::{verify_secret, Params, PublicKey, SecretKey};
use azmara5d::ntt::Q;
use serde_json::Value;
use sha3::{Digest, Sha3_256};

fn polys(v: &Value) -> Vec<Vec<u32>> {
    v.as_array().unwrap().iter()
        .map(|p| p.as_array().unwrap().iter().map(|c| (c.as_i64().unwrap().rem_euclid(Q as i64)) as u32).collect())
        .collect()
}

fn poly(v: &Value) -> Vec<u32> {
    v.as_array().unwrap().iter().map(|c| c.as_i64().unwrap().rem_euclid(Q as i64) as u32).collect()
}

#[test]
fn opens_python_sealed_flags() {
    let Ok(dir) = std::env::var("AZMARA_CHALLENGE_DIR") else {
        eprintln!("AZMARA_CHALLENGE_DIR not set; skipping");
        return;
    };
    let mut opened = 0;
    for n in [4usize, 8, 16, 32, 64, 128, 256] {
        let pubj: Value = serde_json::from_str(&std::fs::read_to_string(format!("{dir}/challenges/tier-{n:03}.json")).unwrap()).unwrap();
        let privj: Value = serde_json::from_str(&std::fs::read_to_string(format!("{dir}/private/tier-{n:03}.json")).unwrap()).unwrap();
        let p = Params::new(n);
        let pk = PublicKey {
            rho: hex::decode(pubj["public_key"]["rho"].as_str().unwrap()).unwrap().try_into().unwrap(),
            t: polys(&pubj["public_key"]["t"]),
        };
        let s = polys(&privj["s"]);
        assert!(verify_secret(&pk, &s, &p), "verify_secret n={n}");

        let ksk = KemSecretKey {
            sk: SecretKey { s },
            h_pk: h(&[&pk_bytes(&pk)]),
            pk: pk.clone(),
            z: hex::decode(privj["z"].as_str().unwrap()).unwrap().try_into().unwrap(),
        };
        let sf = &pubj["sealed_flag"];
        let e = &sf["encapsulation"];
        let sealed = Sealed {
            enc: Encapsulation {
                msg_id: e["msg_id"].as_str().unwrap().into(),
                context: e["context"].as_str().unwrap().as_bytes().to_vec(),
                blocks: e["blocks"].as_array().unwrap().iter().map(|b| (polys(&b["u"]), poly(&b["v"]))).collect(),
            },
            nonce: hex::decode(sf["nonce"].as_str().unwrap()).unwrap().try_into().unwrap(),
            ciphertext: hex::decode(sf["aead_ciphertext"].as_str().unwrap()).unwrap(),
        };
        let flag = open(&ksk, &sealed, &p).expect("Rust failed to open a Python-sealed flag");
        assert_eq!(std::str::from_utf8(&flag).unwrap(), privj["flag"].as_str().unwrap());
        assert_eq!(hex::encode(Sha3_256::digest(&flag)).len(), 64);
        opened += 1;
        eprintln!("tier n={n:<4} Rust opened Python flag: {}", std::str::from_utf8(&flag).unwrap());
    }
    assert_eq!(opened, 7);
}
