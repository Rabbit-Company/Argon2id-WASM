use argon2::{Algorithm, Argon2, Params, Version};
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

fn to_hex(bytes: &[u8]) -> String {
	bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[wasm_bindgen]
pub fn argon2id_hash(mut message: Vec<u8>, mut salt: Vec<u8>, parallelism: u32, memory: u32, iterations: u32, length: usize) -> Result<String, JsValue> {
	let result = Params::new(memory, iterations, parallelism, Some(length))
		.map_err(|error| error.to_string())
		.and_then(|params| {
			let mut output = vec![0u8; length];
			let hashed = Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
				.hash_password_into(&message, &salt, &mut output)
				.map(|()| to_hex(&output))
				.map_err(|error| error.to_string());
			output.zeroize();
			hashed
		});

	message.zeroize();
	salt.zeroize();
	result.map_err(|error| JsValue::from_str(&error))
}
