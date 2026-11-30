/**
 * Argon2id hashing in WebAssembly, with helpers for the PHC string format
 * (`$argon2id$v=19$m=...,t=...,p=...$salt$hash`) and random salts.
 *
 * Hashing runs in a Web Worker when `argon2id_worker.js` is served next to this module,
 * and on the calling thread otherwise.
 */
declare namespace Argon2id {
	/**
	 * Converts a hexadecimal string to base64.
	 *
	 * @param {string} hexstring - Hexadecimal digits, two per byte.
	 * @returns {string} The same bytes encoded in base64.
	 */
	function hexToBase64(hexstring: string): string;
	/**
	 * Converts a base64 string to uppercase hexadecimal.
	 *
	 * @param {string} str - Base64 text, with or without padding.
	 * @returns {string} The same bytes as uppercase hexadecimal.
	 */
	function base64ToHex(str: string): string;
	/**
	 * Returns a cryptographically random integer in the range [min, max).
	 *
	 * @param {number} min - The smallest possible value.
	 * @param {number} max - One more than the largest possible value.
	 * @returns {number} An unbiased random integer.
	 */
	function randRange(min: number, max: number): number;
	/**
	 * Generates a random salt of 16 letters and digits (about 95 bits of entropy).
	 *
	 * @returns {string} A new random salt.
	 */
	function randomSalt(): string;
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
	const hash: (message: string, salt?: string, p?: number, m?: number, t?: number, l?: number) => Promise<string>;
	/**
	 * Hashes a message and returns it in the PHC string format:
	 * `$argon2id$v=19$m=<memory>,t=<iterations>,p=<parallelism>$<salt>$<hash>` with unpadded base64 salt and hash.
	 *
	 * Takes the same parameters as {@link hash}.
	 *
	 * @returns {Promise<string>} The encoded hash.
	 */
	const hashEncoded: (message: string, salt?: string, p?: number, m?: number, t?: number, l?: number) => Promise<string>;
	/**
	 * Extracts the hash from a PHC string.
	 *
	 * @param {string} hashEncoded - An encoded Argon2id hash.
	 * @returns {string} The hash as lowercase hexadecimal.
	 */
	function hashDecode(hashEncoded: string): string;
	/**
	 * Checks whether a message matches an encoded Argon2id hash.
	 *
	 * Works with hashes from other Argon2 implementations too, including random binary salts.
	 *
	 * @param {string} hashEncoded - An encoded Argon2id hash.
	 * @param {string} message - The message to check, encoded as UTF-8.
	 * @returns {Promise<boolean>} Whether the message matches. Rejects with a reason when the hash is malformed.
	 */
	const verify: (hashEncoded: string, message: string) => Promise<boolean>;
}

export {
	Argon2id as default,
};

export {};
