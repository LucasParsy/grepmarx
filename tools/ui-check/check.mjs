// Load grepmarx pages in headless chromium and record what the browser sees.
//
//   node check.mjs <base url> <output dir>
//
// Logs in (UI_USER / UI_PASSWORD, default: the harness admin account), loads every page of
// PAGES (+ UI_PAGES, comma-separated) and writes <output dir>/report.json and a full-page
// screenshot per page in <output dir>/shots/. For each page the report holds:
//   status, problems   HTTP status; JS exceptions, console errors/warnings, failed requests
//                      and responses >= 400 (server origin stripped, so runs on different
//                      ports compare)
//   versions           jQuery, DataTables, Responsive, Chart.js versions, when loaded as
//                      globals (classic scripts; bundled libraries show null)
//   tables             DataTables on the page (from the DOM, so bundled ones count too), as
//                      "<id>:<rows shown>|<DataTables info text>"
//   canvases           chart canvases with their drawn size
//   select2, fonts     Select2 containers, web fonts actually loaded
// The "interactions" entry exercises the rule pack page: language filter (regex column
// search), "select all on page" helper, column sort.
// Expects the data left by tools/compare/harness.py with KEEP_DATA=1 (project 1, rule
// pack 1, team 1); run through ui-check.sh.
import fs from "fs";
import puppeteer from "puppeteer-core";

const [base, out] = process.argv.slice(2);
if (!base || !out) {
  console.error("usage: node check.mjs <base url> <output dir>");
  process.exit(2);
}
const PAGES = ["/dashboard", "/projects", "/projects/1", "/analysis/scans/new/1",
  "/analysis/workbench/1", "/analysis/dependencies/1", "/analysis/inspector/1", "/rules",
  "/rules/packs", "/rules/packs/edit/1", "/users", "/teams_setting", "/teams_setting/edit/1",
  "/user_edit", "/repos", "/ldap/configuration",
  ...(process.env.UI_PAGES ? process.env.UI_PAGES.split(",") : [])];
const CANDIDATES = [process.env.CHROMIUM, "/usr/bin/chromium-browser", "/usr/bin/chromium",
  "/usr/bin/google-chrome"].filter(Boolean);
const executablePath = CANDIDATES.find(p => fs.existsSync(p));
if (!executablePath) {
  console.error(`no chromium found (tried ${CANDIDATES.join(", ")}): set CHROMIUM`);
  process.exit(2);
}

const shots = `${out}/shots`;
fs.mkdirSync(shots, { recursive: true });
const browser = await puppeteer.launch({ executablePath, args: ["--no-sandbox", "--disable-gpu"],
  defaultViewport: { width: 1440, height: 900 } });
const page = await browser.newPage();
const origin = new URL(base).origin;
const strip = text => text.split(origin).join("");
let problems = [];
page.on("console", m => {
  if (m.type() === "error" || m.type() === "warn" || m.type() === "warning") {
    problems.push(strip(`console.${m.type()}: ${m.text()}`));
  }
});
page.on("pageerror", e => problems.push(strip(`pageerror: ${e.message}`)));
page.on("requestfailed", r => problems.push(strip(`requestfailed: ${r.url()} ${r.failure()?.errorText}`)));
page.on("response", r => { if (r.status() >= 400) problems.push(strip(`HTTP ${r.status()}: ${r.url()}`)); });

// Log in (the harness enables LDAP, which ticks the "LDAP" box by default)
await page.goto(`${base}/login`);
await page.type("input[name=username]", process.env.UI_USER || "admin");
await page.type("input[name=password]", process.env.UI_PASSWORD || "Passw0rd-123");
await page.evaluate(() => { const l = document.getElementById("ldap"); if (l) l.checked = false; });
await Promise.all([page.waitForNavigation(), page.click("button[name=login]")]);
if (new URL(page.url()).pathname === "/login") {
  console.error("login failed");
  process.exit(1);
}

const report = {};
for (const path of PAGES) {
  problems = [];
  const response = await page.goto(base + path, { waitUntil: "networkidle0" });
  await new Promise(resolve => setTimeout(resolve, 400)); // chart animations, late inits
  const state = await page.evaluate(async () => {
    await document.fonts.ready;
    const $ = window.jQuery;
    const dt = $ && $.fn.dataTable;
    return {
      versions: {
        jquery: $ ? $.fn.jquery : null,
        datatables: dt ? dt.version : null,
        responsive: dt && dt.Responsive ? dt.Responsive.version : null,
        chart: window.Chart ? window.Chart.version : null,
      },
      tables: Array.from(document.querySelectorAll(".dt-container table.dataTable")).map(t => {
        const shown = Array.from(t.tBodies[0].rows).filter(r => !r.querySelector(".dt-empty")).length;
        const info = t.closest(".dt-container").querySelector(".dt-info");
        return `${t.id}:${shown}|${info ? info.textContent.trim() : ""}`;
      }),
      canvases: Array.from(document.querySelectorAll("canvas")).map(c => `${c.id}:${c.width}x${c.height}`),
      select2: document.querySelectorAll(".select2-container").length,
      fonts: [...new Set(Array.from(document.fonts).filter(f => f.status === "loaded")
        .map(f => f.family.replace(/"/g, "")))].sort(),
    };
  });
  const name = path.replace(/^\//, "").replace(/\//g, "_");
  await page.screenshot({ path: `${shots}/${name}.png`, fullPage: true });
  report[path] = { status: response.status(), ...state, problems };
}

// Rule pack page: language filter, page selection helper, sort
problems = [];
await page.goto(`${base}/rules/packs/edit/1`, { waitUntil: "networkidle0" });
let interactions;
try {
  interactions = await page.evaluate(() => {
    // From the DOM and the page's exposed functions (the DataTable isn't a global); the
    // table has no paging: every filtered row is shown
    const table = document.getElementById("rules-list-table");
    const count = () => Array.from(table.tBodies[0].rows).filter(r => !r.querySelector(".dt-empty")).length;
    const selected = () => document.getElementById("datatable-selection").value.split(",").filter(x => x).length;
    const result = { rows: count(), perLanguage: {} };
    for (const el of document.querySelectorAll(".l-filter")) {
      const language = el.id.replace("filter-", "");
      filterRules(language);
      if (count() > 0) result.perLanguage[language] = count(); // non-zero only, keeps it short
    }
    filterRules("clear");
    result.afterClear = count();
    switchPageSelection();
    result.selectedAfterSwitch = selected();
    switchPageSelection();
    result.selectedAfterSecondSwitch = selected();
    table.tHead.rows[0].cells[2].click(); // sort by the third column, ascending
    result.firstRuleSorted = table.tBodies[0].rows[0].cells[2].textContent.replace(/\s+/g, " ").trim().slice(0, 60);
    return result;
  });
} catch (e) {
  interactions = { error: String(e) };
}
report.interactions = { ...interactions, problems };

fs.writeFileSync(`${out}/report.json`, JSON.stringify(report, null, 1) + "\n");
await browser.close();
