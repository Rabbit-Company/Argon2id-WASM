import init, { argon2id_hash } from "./argon2id_wasm.js";

/**
 * Argon2id hashing in WebAssembly, with helpers for the PHC string format
 * (`$argon2id$v=19$m=...,t=...,p=...$salt$hash`) and random salts.
 *
 * Hashing runs in a Web Worker when `argon2id_worker.js` is served next to this module,
 * and on the calling thread otherwise.
 */
namespace Argon2id {
	const encoder = new TextEncoder();
	const SALT_CHARACTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

	function bytesToBase64(bytes: Uint8Array): string {
		let binary = "";
		for (const byte of bytes) binary += String.fromCharCode(byte);
		return btoa(binary);
	}

	function base64ToBytes(text: string): Uint8Array {
		const binary = atob(text);
		return Uint8Array.from(binary, (character) => character.charCodeAt(0));
	}

	function memoryCost(m: number): number {
		return m <= 20 ? 2 ** m : m;
	}

	/**
	 * Converts a hexadecimal string to base64.
	 *
	 * @param {string} hexstring - Hexadecimal digits, two per byte.
	 * @returns {string} The same bytes encoded in base64.
	 */
	export function hexToBase64(hexstring: string): string {
		return bytesToBase64(Uint8Array.from(hexstring.match(/[0-9a-f]{2}/gi) ?? [], (pair) => parseInt(pair, 16)));
	}

	/**
	 * Converts a base64 string to uppercase hexadecimal.
	 *
	 * @param {string} str - Base64 text, with or without padding.
	 * @returns {string} The same bytes as uppercase hexadecimal.
	 */
	export function base64ToHex(str: string): string {
		return [...base64ToBytes(str)].map((byte) => byte.toString(16).padStart(2, "0")).join("").toUpperCase();
	}

	/**
	 * Returns a cryptographically random integer in the range [min, max).
	 *
	 * @param {number} min - The smallest possible value.
	 * @param {number} max - One more than the largest possible value.
	 * @returns {number} An unbiased random integer.
	 */
	export function randRange(min: number, max: number): number {
		const range = max - min;
		if (!Number.isSafeInteger(range) || range < 1) throw new RangeError("randRange needs max to be greater than min within the safe integer range");
		if (range === 1) return min;

		const byteCount = Math.ceil(Math.log2(range) / 8);
		const limit = 256 ** byteCount - (256 ** byteCount % range);
		const bytes = new Uint8Array(byteCount);

		while (true) {
			globalThis.crypto.getRandomValues(bytes);
			let value = 0;
			for (const byte of bytes) value = value * 256 + byte;
			if (value < limit) return min + (value % range);
		}
	}

	/**
	 * Generates a random salt of 16 letters and digits (about 95 bits of entropy).
	 *
	 * @returns {string} A new random salt.
	 */
	export function randomSalt(): string {
		return Array.from({ length: 16 }, () => SALT_CHARACTERS.charAt(randRange(0, SALT_CHARACTERS.length))).join("");
	}

	function workerUrl(): URL | null {
		try {
			return new URL("./argon2id_worker.js", import.meta.url);
		} catch {
			return null;
		}
	}

	async function isWorkerAvailable(url: URL | null): Promise<boolean> {
		if (!url || !globalThis.Worker) return false;

		try {
			return (await fetch(url, { method: "HEAD" })).ok;
		} catch {
			return false;
		}
	}

	async function hashBytes(message: Uint8Array, salt: Uint8Array, p: number, m: number, t: number, l: number): Promise<string> {
		try {
			return await hashWith(message, salt, p, m, t, l);
		} finally {
			message.fill(0);
		}
	}

	async function hashWith(message: Uint8Array, salt: Uint8Array, p: number, m: number, t: number, l: number): Promise<string> {
		const onThisThread = async () => {
			await init();
			return argon2id_hash(message, salt, p, m, t, l);
		};

		const url = workerUrl();
		if (!(await isWorkerAvailable(url))) return onThisThread();

		return new Promise<string>((resolve, reject) => {
			const worker = new Worker(url!, { type: "module" });

			worker.onmessage = ({ data }) => {
				worker.terminate();
				data.error ? reject(data.error) : resolve(data.output);
			};

			worker.onerror = () => {
				worker.terminate();
				onThisThread().then(resolve, reject);
			};

			worker.postMessage([message, salt, p, m, t, l]);
		});
	}

	/**
	 * Hashes a message with Argon2id.
	 *
	 * @param {string} message - The message to hash, encoded as UTF-8.
	 * @param {string} [salt=Argon2id.randomSalt()] - The salt, encoded as UTF-8.
	 * @param {number} [p=4] - Parallelism (lanes).
	 * @param {number} [m=16] - Memory cost. Values up to 20 are a power of two in KiB (16 means 2^16 KiB = 64 MiB), larger values are KiB.
	 * @param {number} [t=3] - Iterations.
	 * @param {number} [l=32] - Output length in bytes.
	 * @returns {Promise<string>} The hash as lowercase hexadecimal.
	 */
	export const hash = async (message: string, salt: string = Argon2id.randomSalt(), p: number = 4, m: number = 16, t: number = 3, l: number = 32): Promise<string> =>
		hashBytes(encoder.encode(message), encoder.encode(salt), p, memoryCost(m), t, l);

	/**
	 * Hashes a message and returns it in the PHC string format:
	 * `$argon2id$v=19$m=<memory>,t=<iterations>,p=<parallelism>$<salt>$<hash>` with unpadded base64 salt and hash.
	 *
	 * Takes the same parameters as {@link hash}.
	 *
	 * @returns {Promise<string>} The encoded hash.
	 */
	export const hashEncoded = async (message: string, salt: string = Argon2id.randomSalt(), p: number = 4, m: number = 16, t: number = 3, l: number = 32): Promise<string> => {
		const memory = memoryCost(m);
		const saltBytes = encoder.encode(salt);
		const output = await hashBytes(encoder.encode(message), saltBytes, p, memory, t, l);

		return `$argon2id$v=19$m=${memory},t=${t},p=${p}$${bytesToBase64(saltBytes).replace(/=+$/, "")}$${hexToBase64(output).replace(/=+$/, "")}`;
	};

	/**
	 * Extracts the hash from a PHC string.
	 *
	 * @param {string} hashEncoded - An encoded Argon2id hash.
	 * @returns {string} The hash as lowercase hexadecimal.
	 */
	export function hashDecode(hashEncoded: string): string {
		return base64ToHex(hashEncoded.split("$")[5] ?? "").toLowerCase();
	}

	function sameText(a: string, b: string): boolean {
		let difference = a.length ^ b.length;
		for (let i = 0; i < Math.max(a.length, b.length); i++) difference |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
		return difference === 0;
	}

	/**
	 * Checks whether a message matches an encoded Argon2id hash.
	 *
	 * Works with hashes from other Argon2 implementations too, including random binary salts.
	 *
	 * @param {string} hashEncoded - An encoded Argon2id hash.
	 * @param {string} message - The message to check, encoded as UTF-8.
	 * @returns {Promise<boolean>} Whether the message matches. Rejects with a reason when the hash is malformed.
	 */
	export const verify = async (hashEncoded: string, message: string): Promise<boolean> => {
		const parts = hashEncoded.split("$");
		if (parts.length !== 6) throw "invalid hash";
		if (parts[1] !== "argon2id") throw "unsupported algorithm";
		if (parts[2] !== "v=19") throw "unsupported version";

		const parameters = new Map(parts[3]!.split(",").map((pair) => pair.split("=") as [string, string]));
		const [m, t, p] = ["m", "t", "p"].map((name) => Number(parameters.get(name)));
		if (parameters.size !== 3 || ![m, t, p].every((value) => Number.isSafeInteger(value) && value! > 0)) throw "invalid hash";

		let salt: Uint8Array;
		let digest: string;
		try {
			salt = base64ToBytes(parts[4]!);
			digest = hashDecode(hashEncoded);
		} catch {
			throw "invalid hash";
		}
		if (digest.length === 0) throw "invalid hash";

		return sameText(await hashBytes(encoder.encode(message), salt, p!, m!, t!, digest.length / 2), digest);
	};
}

export default Argon2id;
