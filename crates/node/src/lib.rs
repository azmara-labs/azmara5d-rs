//! Native Node.js bindings (napi-rs) for server-side use. Research scheme - not for production traffic.
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

fn err(e: azmara5d::Error) -> napi::Error { napi::Error::from_reason(e.to_string()) }

#[napi(object)]
pub struct KeyPair { pub public_key: Buffer, pub secret_key: Buffer }

#[napi]
pub fn keygen(n: u32) -> napi::Result<KeyPair> {
    let (pk, sk) = azmara5d::keygen_bytes(n as usize).map_err(err)?;
    Ok(KeyPair { public_key: pk.into(), secret_key: sk.into() })
}

#[napi]
pub fn seal(public_key: Buffer, plaintext: Buffer, context: String) -> napi::Result<Buffer> {
    Ok(azmara5d::seal_bytes(&public_key, &plaintext, context.as_bytes()).map_err(err)?.into())
}

#[napi]
pub fn open(secret_key: Buffer, sealed: Buffer) -> napi::Result<Buffer> {
    Ok(azmara5d::open_bytes(&secret_key, &sealed).map_err(err)?.into())
}

#[napi]
pub fn sealed_msg_id(sealed: Buffer) -> napi::Result<String> {
    azmara5d::sealed_msg_id(&sealed).map_err(err)
}
