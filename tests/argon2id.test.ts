import { describe, expect, test } from "bun:test";
import Argon2id from "../src/argon2id";

describe("hash", () => {
	test("matches the reference implementation", async () => {
		expect(await Argon2id.hash("password", "somesalt", 1, 65536, 2, 32)).toBe("09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7");
	});

	test("treats memory up to 20 as a power of two", async () => {
		expect(await Argon2id.hash("password", "somesalt", 1, 16, 2, 32)).toBe(await Argon2id.hash("password", "somesalt", 1, 65536, 2, 32));
	});

	test("keeps the output of the parameters used by Passky clients", async () => {
		expect(await Argon2id.hash("password", "somesalt", 4, 32, 32, 64)).toBe(
			"ab3f5366ae4ed92831e801c5d0bf8aff197be3c65acd8f77ef199c7e70f4abbf8fe44c86df3db9634ce35e204445206dceef11f0e397bb4b5f70690a2eb4d9e1",
		);
		expect(await Argon2id.hash("passky", "0123456789abcdef", 4, 65536, 3, 64)).toBe(
			"ff1e9190975fc5e89bc11cdc42397a6cc74eace2798fc47a03df23908742d5275e102e1dbd34d5997805b0fa3598e84afa88bfa83c52a403b3310e221124adf5",
		);
	});

	test("hashes unicode messages", async () => {
		expect(await Argon2id.hash("č ž 🔑", "saltsaltsaltsalt", 2, 256, 1, 16)).toBe("5da8796bb48a902799cd31580c5573cf");
	});

	test("returns the requested length", async () => {
		for (const length of [4, 16, 32, 64, 128]) {
			expect(await Argon2id.hash("password", "somesalt", 1, 64, 1, length)).toHaveLength(length * 2);
		}
	});

	test("produces different output for different salts", async () => {
		expect(await Argon2id.hash("password", "somesalt", 1, 64, 1, 32)).not.toBe(await Argon2id.hash("password", "othersalt", 1, 64, 1, 32));
	});

	test.each([
		["memory cost is too small", 4, 21, 1, 32],
		["not enough threads", 0, 64, 1, 32],
		["time cost is too small", 1, 64, 0, 32],
		["output is too short", 1, 64, 1, 3],
	])("rejects invalid parameters with %s", async (message, p, m, t, l) => {
		await expect(Argon2id.hash("password", "somesalt", p, m, t, l)).rejects.toThrow(message);
	});

	test("rejects when memory can not be allocated and stays usable", async () => {
		await expect(Argon2id.hash("password", "somesalt", 1, 4194300, 1, 32)).rejects.toThrow("out of memory");
		expect(await Argon2id.hash("password", "somesalt", 1, 65536, 2, 32)).toBe("09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7");
	});
});

describe("hashEncoded and verify", () => {
	test("encodes parameters, salt and digest", async () => {
		const encoded = await Argon2id.hashEncoded("password", "somesalt", 1, 16, 2, 32);
		expect(encoded).toBe("$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc");
		expect(Argon2id.hashDecode(encoded)).toBe("09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7");
	});

	test("verifies the correct message", async () => {
		const encoded = await Argon2id.hashEncoded("9b2e6f0c4a71", Argon2id.randomSalt(), 1, 64, 1, 32);
		expect(await Argon2id.verify(encoded, "9b2e6f0c4a71")).toBe(true);
		expect(await Argon2id.verify(encoded, "9b2e6f0c4a72")).toBe(false);
	});

	test.each([
		["invalid hash", "$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbHQ"],
		["unsupported algorithm", "$argon2i$v=19$m=64,t=1,p=1$c29tZXNhbHQ$CTFh"],
		["unsupported version", "$argon2id$v=16$m=64,t=1,p=1$c29tZXNhbHQ$CTFh"],
		["invalid hash", "$argon2id$v=19$m=64,t=1$c29tZXNhbHQ$CTFh"],
	])("rejects with %s", async (reason, encoded) => {
		await expect(Argon2id.verify(encoded, "password")).rejects.toBe(reason);
	});
});

describe("randomSalt", () => {
	test("is 16 alphanumeric characters", () => {
		for (let i = 0; i < 200; i++) expect(Argon2id.randomSalt()).toMatch(/^[a-zA-Z0-9]{16}$/);
	});

	test("does not repeat", () => {
		const salts = new Set(Array.from({ length: 1000 }, () => Argon2id.randomSalt()));
		expect(salts.size).toBe(1000);
	});
});

describe("encoding helpers", () => {
	test("converts between hex and base64", () => {
		const hex = "09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7";
		expect(Argon2id.base64ToHex(Argon2id.hexToBase64(hex)).toLowerCase()).toBe(hex);
	});

	test("keeps random ranges inside bounds", () => {
		for (let i = 0; i < 1000; i++) {
			const value = Argon2id.randRange(5, 17);
			expect(value).toBeGreaterThanOrEqual(5);
			expect(value).toBeLessThan(17);
		}
	});
});

describe("hashes from other Argon2 implementations", () => {
	const vectors: [string, string, string][] = [
		["PHP with a binary salt", "4d7f2a9c1e8b", "$argon2id$v=19$m=1024,t=2,p=1$c91bCpVs27OfwwgJIN9EMg$b15i/Ln1PgbEdoUm9jcrlzNQrRieR/0t+YH6egQNH7I"],
		["PHP with a unicode password", "pässwörd 🔑", "$argon2id$v=19$m=4096,t=3,p=1$CKNyBXhSf9muP/gq/AVEiA$TUHmQMhvuPzTB1ColucrPDK+euUwkOrLmG9jh9jwi3Y"],
		["Bun with a 32 byte salt", "Bun vector", "$argon2id$v=19$m=2048,t=2,p=1$qy2eDs60BoPo6mxKU8QP6I9TsCh2jgX0/Bcq2uxdju8$TL2TTk148593jGZKqtnHA410YPV+3Ir4Xo+cQOIayNg"],
		["PHP with 16 KiB of memory", "tiny memory", "$argon2id$v=19$m=16,t=3,p=1$M9Bov62T6+/4DeTKGat4hw$u8aokeoXkh2J2ZNCoqw+fu3hsvot6nEev1tNZ8ZtOYs"],
		["Bun with 16 KiB of memory", "tiny memory", "$argon2id$v=19$m=16,t=3,p=1$KauTKYK/4UnlrH9aUQiixGzbpcZSQ6T93fU6nvNBmsg$JWMeZ8BzcKT5+p3kFLauNkLhmIAmtVmRcBh3WtJCJYM"],
	];

	test.each(vectors)("verify the right message from %s", async (_source, message, encoded) => {
		expect(await Argon2id.verify(encoded, message)).toBe(true);
	});

	test.each(vectors)("refuse a wrong message from %s", async (_source, message, encoded) => {
		expect(await Argon2id.verify(encoded, `${message}!`)).toBe(false);
	});
});

describe("small memory costs", () => {
	test("are converted once and verify again", async () => {
		const encoded = await Argon2id.hashEncoded("password", "somesalt", 1, 4, 1, 32);
		expect(encoded).toStartWith("$argon2id$v=19$m=16,t=1,p=1$");
		expect(Argon2id.hashDecode(encoded)).toBe(await Argon2id.hash("password", "somesalt", 1, 4, 1, 32));
		expect(await Argon2id.verify(encoded, "password")).toBe(true);
	});
});

describe("verify", () => {
	test.each([
		["$argon2id$v=19$m=abc,t=1,p=1$c29tZXNhbHQ$CTFh"],
		["$argon2id$v=19$m=64,t=0,p=1$c29tZXNhbHQ$CTFh"],
		["$argon2id$v=19$m=64,t=1,p=1,x=2$c29tZXNhbHQ$CTFh"],
		["$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbHQ$"],
		["$argon2id$v=19$m=64,t=1,p=1$!!!$CTFh"],
	])("rejects the malformed hash %s", async (encoded) => {
		await expect(Argon2id.verify(encoded, "password")).rejects.toBe("invalid hash");
	});

	test("reads parameters in any order", async () => {
		const encoded = await Argon2id.hashEncoded("order", "somesalt", 1, 64, 1, 32);
		const reordered = encoded.replace("m=64,t=1,p=1", "p=1,t=1,m=64");
		expect(await Argon2id.verify(reordered, "order")).toBe(true);
	});

	test("accepts unicode salts", async () => {
		const encoded = await Argon2id.hashEncoded("message", "sól 🧂 salt", 1, 64, 1, 32);
		expect(await Argon2id.verify(encoded, "message")).toBe(true);
	});
});

describe("randomness", () => {
	test("covers large ranges without leaving them", () => {
		for (const [min, max] of [[0, 2 ** 32], [0, 2 ** 40], [-(2 ** 30), 2 ** 30], [7, 8]]) {
			for (let i = 0; i < 200; i++) {
				const value = Argon2id.randRange(min!, max!);
				expect(Number.isInteger(value)).toBe(true);
				expect(value).toBeGreaterThanOrEqual(min!);
				expect(value).toBeLessThan(max!);
			}
		}
	});

	test("reaches the top half of 32 bit ranges", () => {
		const values = Array.from({ length: 200 }, () => Argon2id.randRange(0, 2 ** 32));
		expect(values.some((value) => value >= 2 ** 31)).toBe(true);
	});

	test("refuses empty or unsafe ranges", () => {
		expect(() => Argon2id.randRange(5, 5)).toThrow(RangeError);
		expect(() => Argon2id.randRange(5, 1)).toThrow(RangeError);
		expect(() => Argon2id.randRange(0, 2 ** 60)).toThrow(RangeError);
	});

	test("uses every letter and digit in salts", () => {
		const seen = new Set(Array.from({ length: 400 }, () => Argon2id.randomSalt()).join(""));
		expect(seen.size).toBe(62);
	});
});
