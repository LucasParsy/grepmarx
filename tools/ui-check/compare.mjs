// Compare two check.mjs outputs and build side-by-side screenshots.
//
//   node compare.mjs <old dir> <new dir> <output dir>
//
// Prints, per page, every difference between the two report.json files: problems only
// in one run, changed status/tables/canvases/Select2/fonts, and library versions (info
// only: expected after an upgrade). Writes <output dir>/<page>.png with the old (left)
// and new (right) screenshots for every page.
// Exit status: 0 if nothing differs except library versions, 1 otherwise.
import fs from "fs";
import path from "path";
import puppeteer from "puppeteer-core";

const [oldDir, newDir, out] = process.argv.slice(2);
if (!out) {
  console.error("usage: node compare.mjs <old dir> <new dir> <output dir>");
  process.exit(2);
}
const read = dir => JSON.parse(fs.readFileSync(`${dir}/report.json`, "utf8"));
const before = read(oldDir);
const after = read(newDir);
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

let differences = 0;
for (const key of [...new Set([...Object.keys(before), ...Object.keys(after)])]) {
  const a = before[key];
  const b = after[key];
  const lines = [];
  if (!a || !b) {
    lines.push(`  only in the ${a ? "old" : "new"} run`);
    differences++;
  } else {
    const removed = a.problems.filter(p => !b.problems.includes(p));
    const added = b.problems.filter(p => !a.problems.includes(p));
    for (const p of added) lines.push(`  + ${p}`);
    for (const p of removed) lines.push(`  - ${p}`);
    differences += added.length + removed.length;
    for (const field of Object.keys({ ...a, ...b })) {
      if (field === "problems" || same(a[field], b[field])) continue;
      if (field === "versions") {
        lines.push(`  (versions) ${JSON.stringify(a[field])} -> ${JSON.stringify(b[field])}`);
      } else {
        lines.push(`  ${field}: ${JSON.stringify(a[field])} -> ${JSON.stringify(b[field])}`);
        differences++;
      }
    }
    const kept = b.problems.filter(p => a.problems.includes(p)).length;
    if (kept) lines.push(`  (${kept} problem(s) in both runs)`);
  }
  if (lines.length) console.log(`${key}\n${lines.join("\n")}`);
}

// Side-by-side screenshots, rendered by chromium (no image library needed)
fs.mkdirSync(out, { recursive: true });
const CANDIDATES = [process.env.CHROMIUM, "/usr/bin/chromium-browser", "/usr/bin/chromium",
  "/usr/bin/google-chrome"].filter(Boolean);
const browser = await puppeteer.launch({ executablePath: CANDIDATES.find(p => fs.existsSync(p)),
  args: ["--no-sandbox", "--disable-gpu", "--allow-file-access-from-files"],
  defaultViewport: { width: 2000, height: 700 } });
const page = await browser.newPage();
const html = path.resolve(out, ".side-by-side.html");
for (const name of fs.readdirSync(`${newDir}/shots`).filter(f => f.endsWith(".png")).sort()) {
  const left = path.resolve(oldDir, "shots", name);
  const right = path.resolve(newDir, "shots", name);
  const cell = (label, file) => `<div><b>${label}</b><br>${fs.existsSync(file)
    ? `<img src="file://${file}" style="width:992px">` : "(missing)"}</div>`;
  fs.writeFileSync(html, `<body style="margin:0;display:flex;gap:16px;background:#f0f;font:16px sans-serif">${cell("OLD", left)}${cell("NEW", right)}</body>`);
  await page.goto(`file://${html}`, { waitUntil: "load" });
  await page.screenshot({ path: path.join(out, name), fullPage: true });
}
fs.rmSync(html);
await browser.close();

console.log(differences ? `${differences} difference(s)` : "no difference (except library versions)");
process.exit(differences ? 1 : 0);
