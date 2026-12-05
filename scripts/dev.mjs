import { context } from "esbuild";
import { spawn } from "node:child_process";
import { mkdir } from "node:fs/promises";
import { createRequire } from "node:module";

await mkdir("public", { recursive: true });
const ctx = await context({
  entryPoints: ["web/main.ts"],
  bundle: true,
  outfile: "public/app.js",
  format: "esm",
  target: "es2022",
  sourcemap: true,
});
await ctx.watch();

const require = createRequire(import.meta.url);
const tsx = require.resolve("tsx/cli");
const child = spawn(process.execPath, [tsx, "watch", "src/server.ts"], {
  stdio: "inherit",
  env: { ...process.env, NODE_ENV: "development" },
});

const stop = async () => {
  child.kill("SIGTERM");
  await ctx.dispose();
};
process.on("SIGINT", () => {
  void stop().finally(() => process.exit(0));
});
process.on("SIGTERM", () => {
  void stop().finally(() => process.exit(0));
});
child.on("exit", (code) => {
  void ctx.dispose().finally(() => process.exit(code ?? 0));
});
