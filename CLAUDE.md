# CLAUDE.md

Context for Claude Code sessions on grepmarx. Keep it current when something here changes.

## Project

Grepmarx: Flask web GUI for application security scans of uploaded source archives:
opengrep (SAST), owasp-depscan + cdxgen (SCA), Microsoft ApplicationInspector, scc
(lines of code). Maintained fork of Orange-Cyberdefense/grepmarx (upstream unmaintained),
breaking reworks are fine. The long-term plan (phases: upgrades, data model rework,
filtering UI, incremental scans, REST API/MCP/chatbot, CodeQL) is in `ROADMAP.md`, a
local file ignored by git: read it before starting work and keep it updated.

Layout: `app/` holds the blueprints `base` (auth, dashboard, teams), `administration`
(users, rule repos, LDAP), `projects`, `analysis` (scans, workbench, celery task in
`analysis/util.py`) and `rules`; `config.py`, `constants.py` (tool paths, statuses);
`app/third-party/` holds the vendored binaries. `frontend/src/` (TypeScript: `common.ts`,
one entry per page in `pages/`, helpers in `lib/`; bundled by Vite into `app/base/static/dist/`),
`frontend/vendor/adminlte/` (AdminLTE 3.2, vendored); `package.json`, `vite.config.ts`,
`tsconfig.json` at the root. `migrations/` (Alembic via
Flask-Migrate), `tests/` (pytest suite), `tools/compare/` (before/after comparison of the
HTML), `tools/ui-check/` (before/after comparison in headless chromium),
`docker/alpine/` (single-container image + devcontainer), `Dockerfile` +
`docker-compose.yml` (multi-container deployment).

## Working conventions

- Commit directly on `main`, only when asked; never push unless asked.
- Write detailed commit messages and docstrings; the maintainer trims them by hand.
- Before each commit, run ruff (config in `ruff.toml`) on the Python files of the commit:
  `ruff check --fix <files>` then `ruff format <files>`; the repository is clean, so it
  stays clean. Binary: the one bundled with the VS Code extension,
  `~/.vscode-server/extensions/charliermarsh.ruff-*/bundled/libs/bin/ruff`.
- Type-annotate new or rewritten functions (at least signatures). Code must run on
  Python 3.15 (devcontainer, Alpine image and main Dockerfile).
- Page scripts are TypeScript only (`frontend/src/`, strict mode), with async/await; no
  `.js` file nor inline `<script>` in templates (only inline handlers calling `expose()`d
  functions, JSON data blocks, and the base templates' `<script>0</script>`). Check with `npm run build` (runs `tsc`, then Vite).
- Every change is verified with the test suite; tests are adapted with each feature
  (e.g. the future REST API will need its own tests and fixtures).

## Dev environment (VS Code devcontainer, Alpine, `docker/alpine/Dockerfile` target `dev`)

- venv `/opt/venv` (Python 3.15); `postCreateCommand` installs `requirements-pgsql.txt`
  and `requirements-dev.txt`. Redis and PostgreSQL 17 are started by
  `grepmarx-services services` (state, logs, socket in `/var/lib/grepmarx`).
- The app itself is **not** started automatically: run the VS Code compound
  "Grepmarx Debug" (Flask + Celery). Scans go to the `scans` queue (celery
  `task_routes` in `app/config.py`): a worker started without `-Q scans` never picks
  them up, and scans stay "pending". Worker logs go to its terminal; each scan also
  logs to `data/projects/<project>/snapshots/<snapshot>/analyses/<analysis>/scan.log`. Queued tasks:
  `redis-cli llen scans`.
- Env: `DATABASE_URL=postgresql+psycopg2:///grepmarx?host=/var/lib/grepmarx/run`,
  `GREPMARX_OPENGREP=/usr/local/bin/opengrep` (opengrep is not vendored: both Dockerfiles
  download a pinned, sha256-checked 2.x release, keep them in sync; native installs use
  the one in the `PATH`), `GREPMARX_APPLICATION_INSPECTOR` points to a wrapper (the vendored
  AppInspector launcher is glibc-only) that resolves the .dll relative to the current
  directory, so run the app from the repo root.
- Frontend: `npm ci` (postCreateCommand), then `npm run build`; the "Grepmarx Debug"
  compound also runs `npm run watch` (rebuild on change, no type check: reload the page).
  The watcher doesn't reload `vite.config.ts`, new packages or new page entries (the entry list is
  read at start): restart it after changing them.
  While it runs, other builds of the project (`npm run build`, the test session's rebuild)
  stop with "Found another Vite build process".
- The supervisord `app:web` / `app:worker` programs are for the `app` image only
  (`/opt/grepmarx` doesn't exist in the devcontainer).

## Testing

```bash
pytest -p no:cacheprovider                 # temp SQLite, ~10 s
pytest -p no:cacheprovider --db postgres   # temp PostgreSQL db (devcontainer socket or GREPMARX_TEST_PG_URL), always dropped
pytest -p no:cacheprovider --run-network   # + git clone and LDAP (~20 s) tests
```

- The session first runs `npm run build` when `frontend/`, `package*.json`, `vite.config.ts`
  or `tsconfig.json` are newer than the build's manifest (needs `node_modules`: `npm ci`).
- The suite (`tests/`) drives the real app through the Flask test client, including a
  real opengrep + AppInspector scan (eager celery) and a real depscan scan
  (`tests/test_sca.py`, skipped without a downloaded vdb). It runs in a temporary cwd holding
  its own `data/` and an `app/` symlink; the temp dir is kept only after a failure.
- Expected today: 176 passed, 2 skipped (network). Keep the default run fast: a slow test
  (> ~2 s, check with `--durations=10`) goes behind `pytest.mark.network` or gets cheaper fixtures.
- In tests, open `db_context()` only around queries, never around client requests (a
  request reuses the current app context and its teardown detaches loaded objects).
- For changes that shouldn't alter output (upgrades, refactors):
  `tools/compare/compare.sh [--pg] [REV]` diffs every page/download between REV and the
  working tree (`--pg`: PostgreSQL + real worker + git clone). Exit 0 = identical.
- For changes with a migration: `tools/compare/upgrade-check.sh [--pg] [REV]` makes data
  with REV (harness, kept), crawls every page reachable from `/` with REV (`crawl.py`),
  upgrades with the working tree (`flask db upgrade` + `data/`), checks the schema against
  the models, crawls again and diffs both crawls. Exit 0 = upgrade ok and identical pages;
  expected differences are reviewed like `compare.sh`'s. URLs built by page scripts are
  listed in `crawl.py` `JS_LINKS` (the workbench's code views and details come from its rows
  endpoint, `workbench_links()`), GET routes with side effects in `DENY`: update them with
  new pages.
- For frontend changes (JS/CSS libraries, templates, page scripts):
  `tools/ui-check/ui-check.sh [REV]` loads ~16 pages of REV and of the working tree in
  headless chromium (devcontainer image: `chromium`; puppeteer-core installed on first run)
  and reports JS errors, failed requests, DataTables/charts/fonts state, plus side-by-side
  screenshots in `/tmp/grepmarx-ui-check/side-by-side/` (Read them to eyeball the layout).
  Exit 0 = same behaviour (library versions aside). Errors present in both runs are known
  bugs (ROADMAP quick fixes). New pages: `UI_PAGES=/a,/b`.
- Clean-venv check on another Python (catches missing transitive deps): create a venv
  with `uv` in a temp dir (set `UV_PYTHON_INSTALL_DIR`/`UV_CACHE_DIR` to keep uv out of
  `~/.local`), install `requirements-pgsql.txt` + `requirements-dev.txt`, run pytest.

## Pitfalls (learned the hard way)

- **Never run the app against an empty database from the repo root**: the first-run code
  (`base/routes.py`, no user yet) empties `data/projects` and `data/rules`. Use a copy.
- Data model: `Project` 1–n `Snapshot` (one upload: archive, extracted sources, lines
  count) 1–n `Analysis` (one scan run: status, warnings in `error_message`, findings,
  dependencies, AppInspector result). Files: `data/projects/<p>/snapshots/<s>/` (archive,
  `extract/`) and its `analyses/<a>/` (`reports/`, `rules/` (copied rules, only while the scan runs), `exports/`, `scan.log`); use the
  `path` properties of the models, never rebuild these paths. Pages showing one result use
  `Project.latest_snapshot` / `latest_analysis`; `Project.status` / `error_message` are
  those of the latest analysis. `Project.occurences_count` / `risk_level` cache the latest
  analysis: call `update_project_summary()` whenever the latest snapshot or analysis changes
  (upload, deletion, scan end).
- SAST results: `Vulnerability` (one rule in one analysis: its metadata as scanned, `title` = rule
  id) 1–n `Detection` (one location: position, `snippet`, `dataflow` JSON list) n–1 `Finding`
  (per project, unique `fingerprint`; holds the triage `status`, so it carries over to later
  scans). Fingerprint = hash(tool, rule id, file path, normalized matched code, rank among
  identical matches), from `analysis/detections.py`; columns are 1-based *bytes*. Deleting
  analyses must call `remove_orphan_findings()` (findings no analysis detects any more).
  Workbench URLs (`/analysis/codeview/<id>`, `occurence_details`) take detection
  ids.
- Triage (`analysis/triage.py`): change a finding's status only through `set_status()`, which
  records a `TriageEvent` (author, old / new status, reason, batch id) and sets / clears
  `Finding.agent_triaged`; comments through `add_comment()` (`FindingComment`). The author is
  always a user (an agent acts on behalf of its API token's user, flagged `by_agent`);
  `author_name` is kept so history survives user deletion. Both
  append to the finding's collections: since SQLAlchemy 2.0, setting `child.finding = f` alone
  doesn't add the child to the session. Statuses change through the
  workbench's JSON `status` endpoint; the details modal's comment route is a POST form with CSRF
  (the workbench page renders the token used by its scripts).
- Results query (`analysis/findings_query.py`): filtering (JSON `{field: {operator: value}}`),
  grouping and paging of an analysis' rows run in SQL, for the workbench and later the API /
  MCP; a new filterable column is an entry in `FIELDS`, a new sort
  key one in `SORTS`; the filter `{"any": {"contains": text}}` searches every text field. Bulk status changes go through
  `triage.set_status_bulk()` (one batch id); `select_findings()` resolves a "filters + group"
  selection (API / MCP). The workbench's JSON endpoints (`/analysis/<id>/results/groups`,
  `rows`, `status`, `comment`, in `analysis/routes.py`) take JSON bodies; `status` / `comment`
  need the page's CSRF token in an `X-CSRFToken` header and take detection ids, checked to
  belong to the analysis (`findings_query.detection_findings()`). The workbench's results table
  (`frontend/src/lib/results_table.ts`) is built from them: groups from one `groups` request
  (every combination of the grouped fields), rows a page at a time (`WORKBENCH_PAGE_SIZE`);
  the fields, their labels and enum values come from `findings_query.fields_info()`. Its filters
  (popover, chips) are in `lib/results_filters.ts`, its columns in `lib/results_columns.ts`. Rows stay displayed after a status change even
  if they no longer match: `setStatus()` moves the groups' next offset back so that no row is skipped. Flask's
  `jsonify` sorts object keys: never rely on the key order of an answer.
- Finding lifecycle (`analysis/lifecycle.py`): `Finding.state` (new / open / fixed / reopened),
  first / last seen and fixed-in analyses, `Analysis.new_findings_count` / `fixed_findings_count`
  are recomputed from all the project's analyses by `update_lifecycle()`, which
  `update_project_summary()` calls. An analysis fixes a finding only if it *covers* it: finished,
  SAST ran completely (`sast_rule_ids` set, `sast_incomplete` false), the rule was in
  `sast_rule_ids` and the file isn't in the analysis' ignore list. Only SAST analyses count: the
  first one is the starting point (its findings are "open", though counted as new). Badges in
  the UI show `Finding.state` (the current state), the single source of truth.
- Project status: `STATUS_FINISHED = 1`, `STATUS_ANALYZING = 2`. Unauthenticated
  requests get a 403 page, not a redirect. `User.role` is a string ("0"/"1").
- PostgreSQL: keep **psycopg2** and name it in URLs (`postgresql+psycopg2://`).
  SQLAlchemy 2.1 maps a bare `postgresql://` to psycopg 3, with which PostgreSQL rejects
  the string-vs-integer ID comparisons all over the code. `config.py` maps
  `DB_ENGINE=postgresql`; a raw `DATABASE_URL` must include the driver.
- Pinned on purpose: `chardet==5.2.0` (chardet 7 misdetects Latin-1 / Windows-1252 files
  in the code view). `celery[redis]` is needed (kombu's redis transport imports
  `packaging`).
- depscan 6 / cdxgen 12 (`sca_scan()`): cdxgen runs with `--no-install-deps` (an install
  runs code from the upload: pip builds sdists with setup.py; sandboxed installs are a
  ROADMAP item), and depscan gets an environment without `VIRTUAL_ENV`/`CONDA_PREFIX`,
  otherwise cdxgen reports grepmarx's own venv packages as the project's. Pass cdxgen
  options as `--cdxgen-args=--opt` (argparse rejects a separate value starting with
  `--`). The vdb (`--vdb-scope app`, ~4.6 GB) lives in `VDB_HOME`: default `data/vdb`,
  `/var/lib/grepmarx/vdb` in the devcontainer; depscan re-downloads it when older than
  `VDB_AGE_HOURS` (48 h). VDR format: `description` is a title (full markdown in
  `detail`), the affected version is a range (version from the purl), insights are joined
  by a literal `\n`, component properties (`SrcFile`) are only in the SBOM
  (`sbom-<type>.cdx.json`, merged by `merge_sbom_properties()`).
- SAST results: `sast_scan()` reads opengrep's JSON (its SARIF lacks impact/likelihood, used for
  the severity, sorts CWE/OWASP and hides references in markdown) and converts it with
  `analysis/detections.py` into tool-independent `DetectionRecord`s, which are fingerprinted and stored; a
  future tool gets its own converter to the same record. opengrep prefixes rule ids with the
  `--config` folder relative to the cwd, dotted (`data.projects.1.….rules.<id>`): stripped in the
  records and in the SARIF / text exports (`clean_report_paths()`). opengrep 2.x writes
  `dataflow_trace` as a list of steps (`kind` source / through / sink, nested `children`).
- Rules sync / `/rules/add` validate with `opengrep scan --validate --json` (one call per
  repository folder, ~1–3 s): valid config = exit 0 and *empty* stdout; most errors carry
  `path`, rule parse errors (invalid pattern) only a dotted `rule_id`
  (`<folder relative to cwd, dotted>.<id>`); "Semgrep match found" errors are lint advice,
  ignored. Non-rule YAML (no `rules:` key) is reported invalid by opengrep but skipped by
  grepmarx before. If opengrep can't run, rules are imported unvalidated (warning).
- CSRF: forms render their token with `form.hidden_tag()`. The suite runs with
  `WTF_CSRF_ENABLED=False`, where `form.csrf_token` doesn't exist (calling it fails);
  `test_deletions_need_csrf_token` turns it back on. Deletions on the project page are POST
  forms carrying `ConfirmForm`'s token.
- WTForms 3.3: choices are `SelectChoice` objects; templates read
  `choice.value` / `choice.label` (tuple unpacking breaks).
- Page scripts (Vite): each page loads one entry in its `<head>`, `{% block page_script %}{{
  vite_asset("src/pages/<page>.ts") }}{% endblock %}`, or `src/common.ts` (base templates' default).
  Every page entry starts with `import "../common"` (jQuery, Bootstrap, AdminLTE, Font Awesome,
  devicon, flash message toasts, shared functions); `vite_asset()` (`app/base/vite.py`, reads
  `dist/.vite/manifest.json`) writes the stylesheet links of the entry and its chunks, then the
  module script. The base templates end their `<head>` with a classic `<script>0</script>`, after
  all the stylesheets: it makes the parser wait for them (module scripts don't), otherwise Firefox
  can show the page unstyled while they load. Entries are every file of `frontend/src/pages/` (`vite.config.ts`). Bundles are
  ES modules: they run deferred (after parsing, before DOMContentLoaded) and create no globals:
  functions called from inline handlers (`onclick`, also in fetched fragments) are put on `window`
  with `expose()` (`frontend/src/lib/expose.ts`). Templates pass data to the page script as JSON:
  `<script type="application/json" id="…">{{ data | tojson }}</script>`, read with `jsonData()`
  (`lib/dom.ts`); flash messages are hidden `[data-flash]` elements (`toasts.html`). `dist/` is
  git-ignored: the Dockerfiles build it in a `node:24-alpine` stage; the comparison tools build
  each tree (`tools/frontend-build.sh`).
- Frontend libraries are npm `dependencies` pinned to exact versions (`package.json` + lock),
  imported by the scripts (their CSS too: Vite emits the fonts they reference): jQuery 3
  (Bootstrap 4.6 / AdminLTE 3.2 need it), Bootstrap 4.6 (`bootstrap.bundle.js`), DataTables 2
  (`layout` instead of `dom`) + Responsive 3 with their Bootstrap 4 styling (`lib/datatables.ts`),
  Chart.js 4 (`chart.js/auto`), Select2 (`select2.full.js`, a factory: `select2(window, $)`), Font
  Awesome 6, devicon, EnlighterJS (a global script: `vite.config.ts` appends its export), mark.js,
  Split.js. Types: their own, `@types/jquery`, and `frontend/src/vendored.d.ts` for the others. To
  upgrade: `npm install -E <package>@<version>`. AdminLTE 3.2 stays vendored in
  `frontend/vendor/adminlte/` (its npm package pulls ~60 dependencies and runs a postinstall
  script). `test_template_assets_are_served` checks every asset of the templates.
- Debugging on Python 3.15: debugpy's default `sys.monitoring` tracer crashes when an
  exception leaves a generator expression (WTForms does it); `.vscode/launch.json` sets
  `PYDEVD_USE_SYS_MONITORING=0`. Keep it for any new launch configuration.
- LDAP (flask-ldap3-login 1.x): settings live in `app.config`; `base/util.py`
  `configure_ldap()` reloads them from the database at each LDAP login.
- Migrations: the schema comes only from Alembic (`flask db upgrade`: entrypoints,
  devcontainer `postStartCommand`, test fixture); never `create_all()`. Every schema
  change needs a migration (`flask db migrate`, then review it): `tests/test_migrations.py`
  fails when models and migrations differ. The chain starts at `0001_baseline`; databases
  from the original project's revisions aren't upgraded. Never use the ORM models in a
  migration (they describe the latest schema): use `op`/`sa.table()`/SQL. Migrations keep
  existing data and may move files under `data/` (paths relative to the cwd, as
  `0002_snapshots` does); check a data conversion with `upgrade-check.sh` (Testing).
- A scanner failure doesn't fail the scan: opengrep timeouts, depscan errors/timeouts/no
  SBOM and AppInspector timeouts/missing report become warnings in
  `Project.error_message` on a *finished* project (yellow "Done" badge, dashboard
  callout); details in the scan log. depscan writes no VDR when nothing is vulnerable,
  so a missing VDR alone is not a failure.
- `scratchpadTest/` is a local, git-ignored scratch folder.
