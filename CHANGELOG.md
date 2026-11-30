# Changelog

## 2.2.0

### Security

- The message, salt and Argon2 working memory are wiped inside WebAssembly after every hash, and the encoded message bytes are cleared in JavaScript.
- `verify` compares hashes in constant time.
- `randomSalt` picks every character uniformly, which raises its entropy from about 80 to about 95 bits.

### Fixes

- `verify` now accepts hashes from other Argon2 implementations with binary salts, such as PHP, libsodium and the `argon2` CLI. Salts are passed to WebAssembly as bytes instead of text.
- `verify` reads the memory cost of an encoded hash as KiB. Hashes with 20 KiB or less were treated as powers of two before.
- `hashEncoded` no longer converts memory costs of 4 or less twice.
- `verify` rejects malformed parameters, salts and hashes with `"invalid hash"` and accepts parameters in any order.
- `randRange` works for ranges above 2^24 and throws a `RangeError` for empty or unsafe ranges.
- The worker is loaded relative to the module instead of the page, so bundlers can find it.
- If the worker fails, hashing falls back to the calling thread instead of rejecting.

### Changes

- Updated the Rust `argon2` crate to 0.6 and `wasm-bindgen` to 0.2.130.
- The WebAssembly binary is embedded in the module as a fallback for environments that can not fetch it.
- Added `types` to `package.json` and removed the `typescript` peer dependency.
- `build-rust` no longer runs `cargo update`, so builds are reproducible.
- Updated the build tools: wasm-pack 0.15, bun-plugin-dts 0.4, @rabbit-company/logger 5 and @types/bun 1.4. Type declarations are built without Bun's own types.
- Added a test suite with Argon2 reference vectors and hashes from PHP and Bun.

Hashes from `hash` and `hashEncoded` are identical to 2.1.0.
