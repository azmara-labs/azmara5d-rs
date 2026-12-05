//! WebAssembly bindings for browsers / Next.js. Research scheme - not for production traffic.
use wasm_bindgen::prelude::*;

/// Returns [publicKey, secretKey] as two Uint8Arrays. n: 4..256 (256 = full strength).
#[wasm_bindgen(js_name = keygen)]
pub fn keygen(n: usize) -> Result<js_sys_free::Pair, JsError> {
    let (pk, sk) = azmara5d::keygen_bytes(n).map_err(|e| JsError::new(&e.to_string()))?;
    Ok(js_sys_free::Pair { public_key: pk, secret_key: sk })
}

#[wasm_bindgen]
pub fn seal(public_key: &[u8], plaintext: &[u8], context: &str) -> Result<Vec<u8>, JsError> {
    azmara5d::seal_bytes(public_key, plaintext, context.as_bytes()).map_err(|e| JsError::new(&e.to_string()))
}

#[wasm_bindgen]
pub fn open(secret_key: &[u8], sealed: &[u8]) -> Result<Vec<u8>, JsError> {
    azmara5d::open_bytes(secret_key, sealed).map_err(|e| JsError::new(&e.to_string()))
}

#[wasm_bindgen(js_name = sealedMsgId)]
pub fn sealed_msg_id(sealed: &[u8]) -> Result<String, JsError> {
    azmara5d::sealed_msg_id(sealed).map_err(|e| JsError::new(&e.to_string()))
}

mod js_sys_free {
    use wasm_bindgen::prelude::*;
    #[wasm_bindgen(getter_with_clone)]
    pub struct Pair {
        #[wasm_bindgen(js_name = publicKey)]
        pub public_key: Vec<u8>,
        #[wasm_bindgen(js_name = secretKey)]
        pub secret_key: Vec<u8>,
    }
}
