# azmara5d-rs

Rust implementation of **Azmara-5D v1.1**, a rank-5 Module-LWE KEM (FO transform) with per-message UUIDv4 binding and an AES-256-GCM envelope. It is byte-compatible with the Python reference in `azmara-5d-challenge`.

> **Research / challenge scheme. Not for production traffic.** It is not audited and not fully constant-time (modular reductions use `%`). For Azmara's real traffic, `@azmr/crypto` should call audited ML-KEM-1024 + AES-256-GCM (e.g. `aws-lc-rs` or RustCrypto `ml-kem`).

## Layout

| Path | What |
|---|---|
| `crates/core` | `azmara5d` crate: NTT, MLWE, FO-KEM, UUID binding, AES-GCM, binary codec, CLI |
| `crates/wasm` | `wasm-bindgen` bindings for browsers / Next.js |
| `crates/node` | `napi-rs` native bindings for Node servers |
| `npm/` | TypeScript typings, loader and `smoke.ts` |
| `interop/` | Python opens Rust-sealed messages |

## Build and test

```bash
cargo test --release                                    # NTT vs schoolbook, KEM, tamper, UUID swap, replay
AZMARA_CHALLENGE_DIR=../azmara-5d-challenge \
  cargo test --release -p azmara5d --test python_interop # Rust opens all 7 Python-sealed flags
./target/release/azmara5d-cli bench

# Rust -> Python
./target/release/azmara5d-cli py-seal 256 /tmp/rs.json
python interop/py_open_rust.py ../azmara-5d-challenge /tmp/rs.json

# Node / TypeScript
cargo build --release -p azmara5d-node
cp target/release/libazmara5d_node.so npm/node/azmara5d.linux-x64-gnu.node   # .dylib on macOS, .dll on Windows
node --experimental-strip-types npm/smoke.ts

# Browser / Next.js (WASM)
rustup target add wasm32-unknown-unknown
cargo install wasm-pack
wasm-pack build crates/wasm --target web --release
```

## TypeScript API

```ts
const { publicKey, secretKey } = keygen(256);
const sealed = seal(publicKey, Buffer.from("hi"), "azmara/chat/42");
const id = sealedMsgId(sealed);           // store seen ids to reject replays
const plaintext = open(secretKey, sealed); // throws on tamper / wrong key / relabelled context
```

Sizes at n = 256: public key 2,594 B, secret key 3,908 B, sealed message ≈ 3.2 KB plus the plaintext.

## Benchmarks (release build, single thread)

| n | lattice dim | A·s schoolbook | A·s NTT | speed-up |
|---|---|---|---|---|
| 16 | 80 | 0.0088 ms | 0.0039 ms | 2.3× |
| 64 | 320 | 0.160 ms | 0.022 ms | 7.4× |
| 128 | 640 | 0.586 ms | 0.038 ms | 15.4× |
| 256 | 1280 | 2.419 ms | 0.097 ms | 24.9× |

Full KEM at n = 256: keygen 0.32 ms, encaps 0.37 ms, decaps 0.40 ms (Python: 3.70 / 4.14 ms). From Node: seal(1 KiB) 0.36 ms, open 0.44 ms.

## Hardening backlog before any wider use

- Barrett/Montgomery reduction instead of `%`, and a constant-time review of decaps
- Sample A directly in the NTT domain (as ML-KEM does) and cache it per key
- Ciphertext compression (as ML-KEM does) to shrink the 3.2 KB envelope
- Fuzzing of `codec::decode_*`, and test vectors published alongside the challenge

## Related

- Challenge tiers, spec and Python reference: [azmara-labs/azmara-5d-challenge](https://github.com/azmara-labs/azmara-5d-challenge)

## Licence

MIT. Research and learning code from Azmara Labs. **Not for production use.**
