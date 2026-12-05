import { build } from "esbuild";
import { cp, mkdir } from "node:fs/promises";

await mkdir("public", { recursive: true });
await build({
  entryPoints: ["web/main.ts"],
  bundle: true,
  outfile: "public/app.js",
  format: "esm",
  target: "es2022",
  minify: true,
  legalComments: "none",
  sourcemap: false,
});
await cp("web/index.html", "public/index.html");
await cp("web/styles.css", "public/styles.css");
await cp("web/favicon.svg", "public/favicon.svg");
