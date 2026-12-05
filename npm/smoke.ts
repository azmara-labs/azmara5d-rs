import { createRequire } from "node:module";
import type * as Az from "./index.d.ts";
const az: typeof Az = createRequire(import.meta.url)("./index.js");

const { publicKey, secretKey } = az.keygen(256);
const sealed = az.seal(publicKey, Buffer.from("Bismillah — sealed from TypeScript"), "azmara/chat/42");
const id = az.sealedMsgId(sealed);
const pt = az.open(secretKey, sealed).toString();
console.log(`pk ${publicKey.length} B, sk ${secretKey.length} B, sealed ${sealed.length} B`);
console.log(`msg_id ${id}`);
console.log(`opened: ${pt}`);

const seen = new Set<string>([id]);
console.log(`replay check: ${seen.has(az.sealedMsgId(sealed)) ? "rejected (seen)" : "MISSED"}`);

const bad = Buffer.from(sealed); bad[bad.length - 1] ^= 1;
try { az.open(secretKey, bad); console.log("tamper: MISSED"); }
catch (e) { console.log(`tamper: rejected (${(e as Error).message.split(" (")[0]})`); }

let t = performance.now();
for (let i = 0; i < 500; i++) az.seal(publicKey, Buffer.alloc(1024), "bench");
const sealMs = (performance.now() - t) / 500;
t = performance.now();
for (let i = 0; i < 500; i++) az.open(secretKey, sealed);
console.log(`seal(1KiB) ${sealMs.toFixed(3)} ms, open ${((performance.now() - t) / 500).toFixed(3)} ms (Node native)`);
