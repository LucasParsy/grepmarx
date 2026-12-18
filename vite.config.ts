/**
 * Build of the page scripts: frontend/src/*.ts → app/base/static/dist/ (hashed file names),
 * with a manifest.json read by the templates' vite_asset() helper (app/base/vite.py).
 */
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";

const root = fileURLToPath(new URL("./frontend", import.meta.url));

export default defineConfig({
  root,
  // Flask serves app/base/static/ at /static/
  base: "/static/dist/",
  publicDir: false,
  build: {
    outDir: fileURLToPath(new URL("./app/base/static/dist", import.meta.url)),
    emptyOutDir: true,
    manifest: true,
    sourcemap: true,
    target: "es2022",
    rollupOptions: {
      // One entry per page script, referenced by its path relative to frontend/
      input: {
        common: `${root}/src/common.ts`,
        workbench: `${root}/src/workbench.ts`,
      },
    },
  },
});
