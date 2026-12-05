/** @azmr/crypto-5d — Azmara-5D research scheme (rank-5 MLWE FO-KEM + UUID + AES-256-GCM).
 *  NOT for production traffic: use audited ML-KEM for that. */
export interface KeyPair { publicKey: Buffer; secretKey: Buffer }
/** n: ring degree 4..256 (256 = full strength, lattice dim 1280). */
export function keygen(n: number): KeyPair
/** Seal plaintext to a public key. Each call gets a fresh UUIDv4 msg_id bound to `context`. */
export function seal(publicKey: Buffer, plaintext: Buffer, context: string): Buffer
/** Open a sealed message. Throws on tampering, wrong key, or re-labelled msg_id/context. */
export function open(secretKey: Buffer, sealed: Buffer): Buffer
/** msg_id of a sealed message, for replay checks (store seen ids in your DB). */
export function sealedMsgId(sealed: Buffer): string
