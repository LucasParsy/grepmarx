/**
 * Build of the page scripts: frontend/src/common.ts and frontend/src/pages/*.ts →
 * app/base/static/dist/ (hashed file names), with a manifest.json read by the templates'
 * vite_asset() helper (app/base/vite.py).
 *
 * The libraries (npm dependencies, AdminLTE in frontend/vendor/) and their stylesheets are
 * imported by the scripts: Vite bundles them, and copies the fonts and images their
 * stylesheets reference.
 */
import { readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { defineConfig, type Plugin } from "vite";

const root = fileURLToPath(new URL("./frontend", import.meta.url));

/** Page entries: frontend/src/common.ts (pages without a script of their own) and every
 * file of frontend/src/pages/; templates name them by their path relative to frontend/. */
function entries(): Record<string, string> {
  const pages = readdirSync(`${root}/src/pages`).filter((name) => name.endsWith(".ts"));
  return {
    common: `${root}/src/common.ts`,
    ...Object.fromEntries(pages.map((name) => [name.slice(0, -3), `${root}/src/pages/${name}`])),
  };
}

/**
 * EnlighterJS only ships a browser script declaring a global (`var EnlighterJS = …`), which
 * stays local to its module once bundled: export it.
 */
function enlighterJsModule(): Plugin {
  return {
    name: "grepmarx-enlighterjs-module",
    transform(code, id) {
      if (id.endsWith("/node_modules/enlighterjs/dist/enlighterjs.min.js")) {
        return { code: `${code}\nexport default EnlighterJS;\n`, map: null };
      }
      return null;
    },
  };
}

export default defineConfig({
  root,
  // Flask serves app/base/static/ at /static/
  base: "/static/dist/",
  publicDir: false,
  plugins: [enlighterJsModule()],
  build: {
    outDir: fileURLToPath(new URL("./app/base/static/dist", import.meta.url)),
    emptyOutDir: true,
    manifest: true,
    sourcemap: true,
    target: "es2022",
    // Fonts and images stay files, cached apart from the stylesheets
    assetsInlineLimit: 0,
    rollupOptions: {
      input: entries(),
    },
  },
});
