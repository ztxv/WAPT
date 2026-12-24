import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { defineConfig } from "vite";

const root = import.meta.dirname;
const api = "http://127.0.0.1:8787";

const theme = "../src/wapt/theme.css"; // also used by the saved reports

/** Hash the source, so a test can tell if the built files are older than the code. */
function sourceHash() {
  const files = ["src", "public"].flatMap((folder) =>
    readdirSync(join(root, folder), { recursive: true, withFileTypes: true })
      .filter((entry) => entry.isFile() && /\.(tsx?|css|js|svg)$/.test(entry.name))
      .map((entry) => relative(root, join(entry.parentPath, entry.name)).split(sep).join("/")),
  );
  const hash = createHash("sha256");
  for (const file of [...files, "index.html", theme].sort()) {
    hash.update(`${file}\n${readFileSync(join(root, file), "utf8").replaceAll("\r\n", "\n")}\n`);
  }
  return hash.digest("hex");
}

export default defineConfig({
  build: {
    outDir: "../src/wapt/web",
    emptyOutDir: true,
    assetsInlineLimit: 0,
    // Older targets would rewrite light-dark() into something the eye can't read back.
    cssTarget: ["chrome123", "firefox121", "safari17.5"],
    modulePreload: { polyfill: false },
  },
  plugins: [
    {
      name: "source-hash",
      generateBundle() {
        this.emitFile({ type: "asset", fileName: "source-hash.txt", source: `${sourceHash()}\n` });
      },
    },
  ],
  server: {
    host: "127.0.0.1",
    fs: { allow: [root, join(root, "..", "src", "wapt")] },
    // The API only accepts its own address as Host and Origin, so the dev server uses that.
    proxy: Object.fromEntries(
      ["/api", "/reports", "/plain"].map((path) => [
        path,
        { target: api, changeOrigin: true, headers: { origin: api, "sec-fetch-site": "same-origin" } },
      ]),
    ),
  },
});
