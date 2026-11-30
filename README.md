# Argon2id-WASM

Argon2id password hashing for browsers, Bun, Deno and Node.js. The hashing runs in WebAssembly compiled from the RustCrypto [`argon2`](https://crates.io/crates/argon2) crate.

- Runs in a Web Worker when one is available, so the page stays responsive.
- Reads and writes the standard PHC string format, so hashes work with PHP, libsodium, the `argon2` CLI and other implementations.
- Wipes the message, salt and Argon2 working memory inside WebAssembly after every hash.

## Install

```bash
npm i @rabbit-company/argon2id
```

```js
import Argon2id from "@rabbit-company/argon2id";
```

## Hashing

```js
const hash = await Argon2id.hash(message, salt, parallelism, memory, iterations, length);
```

| Parameter | Default | Meaning |
| --- | --- | --- |
| `message` | | Text to hash, encoded as UTF-8 |
| `salt` | `Argon2id.randomSalt()` | Text salt, encoded as UTF-8. At least 8 bytes |
| `parallelism` | `4` | Lanes, at least 1 |
| `memory` | `16` | Memory cost. Values up to 20 are powers of two in KiB, so `16` means 2^16 KiB (64 MiB). Larger values are KiB. At least 8 KiB per lane |
| `iterations` | `3` | Passes over the memory, at least 1 |
| `length` | `32` | Output length in bytes, at least 4 |

`hash` resolves to the hash as lowercase hexadecimal and rejects with a message when a parameter is out of range or the memory can not be allocated.

```js
const hex = await Argon2id.hash("4d7f2a9c1e8b", Argon2id.randomSalt(), 4, 65536, 3, 32);
```

## Encoded hashes

`hashEncoded` takes the same parameters and returns a PHC string that stores the parameters and salt with the hash.

```js
const encoded = await Argon2id.hashEncoded("4d7f2a9c1e8b");
// $argon2id$v=19$m=65536,t=3,p=4$c0FsVHNhbHRzQWxU$...

const matches = await Argon2id.verify(encoded, "4d7f2a9c1e8b"); // true
const digest = Argon2id.hashDecode(encoded); // the hash as hexadecimal
```

`verify` accepts encoded hashes from other Argon2 implementations too, including ones with random binary salts. It compares in constant time and rejects with `"invalid hash"`, `"unsupported algorithm"` or `"unsupported version"` when the string is malformed.

## Helpers

```js
Argon2id.randomSalt(); // 16 random letters and digits, about 95 bits
Argon2id.randRange(0, 100); // unbiased cryptographically random integer from 0 to 99
Argon2id.hexToBase64("0931"); // "CTE="
Argon2id.base64ToHex("CTE="); // "0931"
```

## Web Worker

Serve `argon2id_worker.js` and `argon2id_wasm_bg.wasm` from `node_modules/@rabbit-company/argon2id/module/` next to the script that imports the library. Hashing then runs in a worker. Without them it runs on the calling thread with the WebAssembly embedded in the module, and gives the same results.

## Building

```bash
bun run build-rust   # compile the Rust code to WebAssembly and embed it
bun run build        # bundle browser, module and dist
bun test
```

`build-rust` needs the `wasm32-unknown-unknown` Rust target.
