"""Python reference opens messages sealed by the Rust implementation.
usage: python interop/py_open_rust.py <python-repo-dir> <rust-sealed.json>..."""
import hashlib, json, sys
import numpy as np
sys.path.insert(0, sys.argv[1])
from mlwe5d import Params, PublicKey, SecretKey, verify_secret
from kem5d import KemSecretKey, H, pk_bytes, enc_from_json, open_

ok = True
for path in sys.argv[2:]:
    d = json.load(open(path))
    p = Params(n=d["n"])
    pk = PublicKey(bytes.fromhex(d["public_key"]["rho"]), [np.array(x, dtype=np.int64) for x in d["public_key"]["t"]])
    s = [np.array(x, dtype=np.int64) for x in d["private"]["s"]]
    assert verify_secret(pk, s, p)
    ksk = KemSecretKey(SecretKey(s), pk, H(pk_bytes(pk)), bytes.fromhex(d["private"]["z"]))
    enc = enc_from_json(d["sealed"]["encapsulation"])
    pt = open_(ksk, enc, bytes.fromhex(d["sealed"]["nonce"]), bytes.fromhex(d["sealed"]["aead_ciphertext"]), p)
    good = pt.decode() == d["plaintext"]
    ok &= good
    print(f"  n={d['n']:<4} Python opened Rust message: {pt.decode()!r}  {'OK' if good else 'MISMATCH'}")
sys.exit(0 if ok else 1)
