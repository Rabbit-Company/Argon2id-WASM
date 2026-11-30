const glue = await Bun.file("./pkg/argon2id_wasm.js").text();
const wasm = await Bun.file("./pkg/argon2id_wasm_bg.wasm").bytes();

const loader = "    const { instance, module } = await __wbg_load(await module_or_path, imports);\n\n    return __wbg_finalize_init(instance, module);";
const loaderWithFallback = `    try {
        const { instance, module } = await __wbg_load(await module_or_path, imports);
        return __wbg_finalize_init(instance, module);
    } catch {
        const binary = Uint8Array.from(atob(base64Wasm), (c) => c.charCodeAt(0));
        const { instance, module } = await WebAssembly.instantiate(binary.buffer, imports);
        return __wbg_finalize_init(instance, module);
    }`;

if (glue.split(loader).length !== 2) throw new Error("Unexpected wasm-bindgen output, the WASM loader was not found exactly once.");

const embedded = `const base64Wasm = "${Buffer.from(wasm).toString("base64")}";\n\n` + glue.replace(loader, loaderWithFallback);

await Bun.write("./src/argon2id_wasm.js", embedded);
await Bun.write("./src/argon2id_wasm_bg.wasm", wasm);
await Bun.write("./src/argon2id_wasm.d.ts", Bun.file("./pkg/argon2id_wasm.d.ts"));
await Bun.write("./src/argon2id_wasm_bg.wasm.d.ts", Bun.file("./pkg/argon2id_wasm_bg.wasm.d.ts"));
