import dts from "bun-plugin-dts";
import { Logger } from "@rabbit-company/logger";
import fs from "fs/promises";

const logger = new Logger();

await fs.rm("./browser", { recursive: true, force: true });
await fs.rm("./module", { recursive: true, force: true });
await fs.rm("./dist", { recursive: true, force: true });

logger.info("Start bulding browser...");
let browserBuild = await Bun.build({
	entrypoints: ["./src/argon2id.ts", "./src/argon2id_worker.ts"],
	outdir: "./browser",
	target: "browser",
	format: "esm",
	minify: {
		identifiers: false,
		syntax: true,
		whitespace: true,
	},
	plugins: [],
});

await Bun.write(Bun.file("./browser/argon2id_wasm_bg.wasm"), Bun.file("./src/argon2id_wasm_bg.wasm"));

if (browserBuild.success) {
	logger.info("Bulding browser complete");
} else {
	logger.error("Bulding browser failed");
}

logger.info("Start bulding module...");
let moduleBuild = await Bun.build({
	entrypoints: ["./src/argon2id.ts", "./src/argon2id_worker.ts"],
	outdir: "./module",
	target: "browser",
	format: "esm",
	minify: false,
	plugins: [dts({ output: { noBanner: true }, compilationOptions: { preferredConfigPath: "./tsconfig.build.json" } })],
});

await Bun.write(Bun.file("./module/argon2id_wasm_bg.wasm"), Bun.file("./src/argon2id_wasm_bg.wasm"));

if (moduleBuild.success) {
	logger.info("Bulding module complete");
} else {
	logger.error("Bulding module failed");
}

fs.cp("./src/index.html", "./dist/index.html", { recursive: true, force: true });

logger.info("Start bundling dist...");
let distBuild = await Bun.build({
	entrypoints: ["./src/index.ts", "./src/argon2id_worker.ts"],
	outdir: "./dist",
	target: "browser",
	format: "esm",
	minify: true,
	sourcemap: "none",
	plugins: [],
});

await Bun.write(Bun.file("./dist/argon2id_wasm_bg.wasm"), Bun.file("./src/argon2id_wasm_bg.wasm"));
await Bun.write(Bun.file("./dist/index.html"), Bun.file("./src/index.html"));

if (distBuild.success) {
	logger.info("Bundling dist complete");
} else {
	logger.error("Bundling dist failed");
	logger.error("Build logs", { logs: distBuild.logs });
}
