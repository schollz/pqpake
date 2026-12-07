import { build } from "esbuild";
import { writeFile, copyFile } from "node:fs/promises";
const result = await build({
  entryPoints: ["src/index.ts"],
  outfile: "dist/browser.js",
  bundle: true,
  format: "esm",
  platform: "browser",
  target: "es2022",
  sourcemap: true,
  metafile: true,
  legalComments: "eof",
  banner: {
    js: "/*! Experimental draft-04 PQ-PAKE. See LICENSE and NOTICE distributed alongside this bundle. */",
  },
});
await writeFile(
  "dist/browser.meta.json",
  JSON.stringify(result.metafile, null, 2) + "\n",
);

await Promise.all([
  copyFile("LICENSE", "dist/LICENSE"),
  copyFile("NOTICE", "dist/NOTICE"),
]);
