"""Drive grepmarx through the Flask test client and save every response, for diffing.

Unlike the test suite (tests/), which asserts expected values, this records the full
output of ~70 requests (first run, pages, rules, project upload + SAST/AppInspector scan,
workbench, exports, administration, LDAP login) so two versions of the code or of the
dependencies can be compared byte for byte. HTML is normalized (CSRF tokens, dates);
downloads are saved as .bin files.

Don't run it directly: use compare.sh (or run.sh / run_pg.sh), which run it from a
throwaway copy of the repository with a throwaway database. The first-run code empties
data/projects and data/rules relative to the current directory.

    python harness.py <out_dir>

Environment: DATABASE_URL (required), EAGER=0 to use a real celery worker (started by
run_pg.sh) instead of eager tasks, GIT_TEST=1 to also clone a public git repository,
KEEP_DATA=1 to skip the final cleanup (the project stays, for tools/ui-check).
"""

import io
import json
import os
import sys
import traceback
import warnings
import zipfile

warnings.simplefilter("default")
sys.path.insert(0, os.getcwd())
from normalize import normalized

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)
RAW = OUT + "-raw"
os.makedirs(RAW, exist_ok=True)

# Sample rule + project ------------------------------------------------------
RULE_YAML_WRITER = None

zbuf = io.BytesIO()
with zipfile.ZipFile(zbuf, "w") as z:
    z.writestr(
        "src/app.py", "import os\n\ndef run(x):\n    return eval(x)\n\nprint(run(input()))\n"
    )
    z.writestr("src/lib.py", "# -*- coding: latin-1 -*-\nNAME = 'caf\xe9'\n".encode("latin-1"))
    z.writestr("requirements.txt", "flask==0.12\n")
    z.writestr("test/skip.py", "eval('1')\n")
ZIP = zbuf.getvalue()

from app import celery, db
from run import app

# Build the schema with the migrations, unless the compared revision's create_app() already
# created it (older revisions call db.create_all()).
with app.app_context():
    if not db.inspect(db.engine).get_table_names():
        from flask_migrate import upgrade

        upgrade()

app.config["WTF_CSRF_ENABLED"] = False
app.config["TESTING"] = False  # keep real error handling (500 pages)
app.config["PROPAGATE_EXCEPTIONS"] = False
EAGER = os.environ.get("EAGER", "1") == "1"
celery.conf.task_always_eager = EAGER
celery.conf.task_eager_propagates = EAGER

c = app.test_client()
log = []


def save(name, method, url, r):
    ct = r.headers.get("Content-Type", "")
    entry = {
        "name": name,
        "method": method,
        "url": url,
        "status": r.status_code,
        "location": r.headers.get("Location"),
        "ct": ct.split(";")[0],
        "len": len(r.data),
    }
    log.append(entry)
    base = f"{len(log):03d}_{name}"
    # raw response, for inspection; out/ holds the normalized version that gets compared
    with open(os.path.join(RAW, base), "wb") as fh:
        fh.write(r.data)
    ext, text = normalized(r.data, ct)
    if ext == ".bin":
        with open(os.path.join(OUT, base + ext), "wb") as fh:
            fh.write(r.data)
    else:
        with open(os.path.join(OUT, base + ext), "w") as fh:
            fh.write(text)
    flag = "" if r.status_code < 400 else "   <<<<<<"
    print(f"{r.status_code} {method} {url} [{entry['ct']}, {entry['len']}B]{flag}", flush=True)
    return r


def get(name, url, **kw):
    return save(name, "GET", url, c.get(url, **kw))


def post(name, url, data, **kw):
    return save(name, "POST", url, c.post(url, data=data, **kw))


def step(fn):
    try:
        fn()
    except Exception:
        print("EXCEPTION in", fn.__name__)
        traceback.print_exc()
        log.append({"name": fn.__name__, "exception": traceback.format_exc()})


PWD = "Passw0rd-123"


def first_run():
    get("root", "/")
    get("welcome", "/welcome")
    post(
        "welcome_post",
        "/welcome",
        {
            "username": "admin",
            "first_name": "Admin",
            "last_name": "User",
            "email": "admin@example.com",
            "password": PWD,
            "password_confirm": PWD,
        },
    )
    get("root2", "/")
    get("login_page", "/login")
    post("login_bad", "/login", {"login": "1", "username": "admin", "password": "nope"})
    post("login", "/login", {"login": "1", "username": "admin", "password": PWD})


def pages():
    for n, u in [
        ("dashboard", "/dashboard"),
        ("projects", "/projects"),
        ("rules", "/rules"),
        ("packs", "/rules/packs"),
        ("repos", "/repos"),
        ("users", "/users"),
        ("teams", "/teams_setting"),
        ("user_edit", "/user_edit"),
        ("ldap", "/ldap/configuration"),
        ("rules_add", "/rules/add"),
        ("packs_create", "/rules/packs/create"),
        ("users_add", "/users/add"),
        ("repos_add", "/repos/add"),
        ("team_add", "/teams_setting/add"),
        ("theme", "/switch-theme"),
        ("static_css", "/static/assets/css/grepmarx-common.css"),
    ]:
        get(n, u)


def rules():
    # written after first_run: the first-run code empties data/rules
    os.makedirs("data/rules/local_rules/python", exist_ok=True)
    with open("data/rules/local_rules/python/test-eval.yaml", "w") as f:
        f.write(
            """rules:
      - id: grepmarx-test-eval
        languages: [python]
        message: Use of eval
        severity: ERROR
        pattern: eval(...)
        metadata:
          cwe: ["CWE-95: Eval Injection"]
          owasp: ["A03:2021 - Injection"]
          impact: HIGH
    """
        )
    get("rules_sync", "/rules/sync")
    get("rules_sync_ok", "/rules/sync_success", follow_redirects=True)
    from app.rules.models import Rule, SupportedLanguage

    with app.app_context():
        rule_ids = [r.id for r in Rule.query.all()]
        py = SupportedLanguage.query.filter_by(name="Python").first().id
    print("rules in db:", rule_ids)
    get("rule_details", f"/rules/details/{rule_ids[0]}")
    post(
        "pack_create_invalid",
        "/rules/packs/create",
        {"save-rule-pack": "1", "name": "", "rules": ""},
    )
    post(
        "pack_create",
        "/rules/packs/create",
        {
            "save-rule-pack": "1",
            "id": "",
            "name": "pack1",
            "description": "d",
            "languages": [str(py)],
            "rules": ",".join(map(str, rule_ids)),
        },
    )
    get("packs2", "/rules/packs")
    get("pack_edit", "/rules/packs/edit/1")
    post(
        "rules_add_post",
        "/rules/add",
        {
            "name": "my rule",
            "rule": "rules:\n  - id: my-rule\n    languages: [python]\n    message: m\n    severity: INFO\n    pattern: exec(...)\n",
        },
    )
    get("rules2", "/rules")


def project_and_scan():
    post("project_create_invalid", "/projects/create", {"name": "", "team": "Global"})
    r = post(
        "project_create",
        "/projects/create",
        {"name": "proj1", "team": "Global", "source_archive": (io.BytesIO(ZIP), "proj1.zip")},
        content_type="multipart/form-data",
    )
    pid = r.get_data(as_text=True)
    get("scans_new", f"/analysis/scans/new/{pid}")
    post(
        "scan_invalid",
        "/analysis/scans/launch",
        {"project_id": pid, "scans": ["SAST"], "rule_packs": []},
    )
    post(
        "scan_launch",
        "/analysis/scans/launch",
        {
            "project_id": pid,
            "rule_packs": ["1"],
            "scans": ["SAST", "Appinspector"],
            "exports": ["SARIF", "TEXT"],
            "ignore_filenames": "/test/\n.min.js",
        },
    )
    if not EAGER:
        import time

        for _ in range(120):
            st = c.get(f"/projects/{pid}/status").get_data(as_text=True)
            if st != "2":  # 2 = STATUS_ANALYZING
                break
            time.sleep(1)
        print("status after wait:", st)
    get("project_dash", f"/projects/{pid}")
    get("project_status", f"/projects/{pid}/status")
    get("project_progress", f"/projects/{pid}/progress")
    from app.analysis.models import (
        Analysis,
        AppInspector,
        InspectorTag,
        Match,
        Vulnerability,
    )

    def results(vulnerability) -> list:
        """SAST results of a rule: detections, or occurences before the Finding model."""
        return getattr(vulnerability, "detections", None) or vulnerability.occurences

    with app.app_context():
        an = Analysis.query.first()
        print(
            "analysis:", an.id, "project status/err:", an.project.status, an.project.error_message
        )
        vulns = [(v.id, v.title, [o.id for o in results(v)]) for v in Vulnerability.query.all()]
        print("vulns:", vulns)
        occ_files = sorted(o.file_path for v in Vulnerability.query.all() for o in results(v))
        print("occurrence files:", occ_files)
        ai = AppInspector.query.first()
        ai_id = ai.id if ai else None
        tag = InspectorTag.query.first()
        match = Match.query.first()
        tag_id, match_id = (tag.id if tag else None), (match.id if match else None)
        print(
            "appinspector:",
            ai_id,
            "tags:",
            InspectorTag.query.count(),
            "matches:",
            Match.query.count(),
        )
        aid = an.id
    get("workbench", f"/analysis/workbench/{aid}")
    # The results table's requests (the page script fills the table from them)
    save(
        "results_groups",
        "POST",
        f"/analysis/{aid}/results/groups",
        c.post(f"/analysis/{aid}/results/groups", json={"by": ["severity", "vulnerability"]}),
    )
    save(
        "results_rows",
        "POST",
        f"/analysis/{aid}/results/rows",
        c.post(f"/analysis/{aid}/results/rows", json={"limit": 2000}),
    )
    for vid, _, occs in vulns:
        for oid in occs:
            get(f"codeview_{oid}", f"/analysis/codeview/{oid}")
            get(f"occ_details_{oid}", f"/analysis/occurence_details/{oid}")
            get(
                f"save_status_{oid}",
                f"/analysis/occurences_table/{oid}/save_status?vulnerabilityId={vid}&status=1",
            )
    if ai_id:
        get("inspector", f"/analysis/inspector/{ai_id}")
    if tag_id:
        get("inspector_excerpt", f"/analysis/inspector/excerpt/{tag_id}")
    if match_id:
        get("inspector_occ", f"/analysis/inspector/occurence/{match_id}")
    get("dependencies", f"/analysis/dependencies/{aid}")
    get("dep_csv", f"/analysis/{aid}/dependencies/export/csv")
    post(
        "dep_md",
        f"/analysis/{aid}/dependencies/export/md",
        {"analysis_id": str(aid), "dependency_column": []},
    )
    get("xls", f"/projects/xls_export/{pid}")
    get("sarif", f"/projects/{pid}/download_sarif_export")
    get("sources", f"/projects/{pid}/download_sources")
    get("logs", f"/projects/{pid}/download_analysis_logs")
    get("projects2", "/projects")
    get("dashboard2", "/dashboard")
    # Reports folder: per analysis (data/projects/<p>/snapshots/<s>/analyses/<a>/reports), or
    # per project (data/projects/<p>/reports) in older revisions
    import glob

    reports_dir = (
        glob.glob(f"data/projects/{pid}/snapshots/*/analyses/*/reports")
        or [f"data/projects/{pid}/reports"]
    )[0]
    reports = sorted(os.listdir(reports_dir))
    print("reports:", reports)
    log.append({"name": "reports", "files": reports})


def admin():
    post(
        "users_add_post",
        "/users/add",
        {
            "save-user": "1",
            "id": "",
            "username": "bob",
            "first_name": "Bob",
            "last_name": "B",
            "email": "bob@example.com",
            "password": PWD,
            "password_confirm": PWD,
            "role": "0",
        },
    )
    get("users2", "/users")
    get("users_edit", "/users/edit/2")
    post(
        "team_add_post",
        "/teams_setting/add",
        {"name": "team1", "members": ["1", "2"], "projects": ["1"]},
    )
    get("teams2", "/teams_setting")
    get("team_edit", "/teams_setting/edit/2")
    if os.environ.get("GIT_TEST") == "1":
        post(
            "repo_add",
            "/repos/add",
            {
                "save-repo": "1",
                "id": "",
                "name": "hello",
                "description": "d",
                "uri": "https://github.com/octocat/Hello-World.git",
            },
        )
        print(
            "cloned files:",
            sorted(os.listdir("data/rules/hello")) if os.path.isdir("data/rules/hello") else None,
        )
        get("repos_list2", "/repos")
        get("repo_pull", "/repos/pull/1")
        get("repo_edit", "/repos/edit/1")
        get("repo_remove", "/repos/remove/1")
        print("after remove:", os.path.isdir("data/rules/hello"))
    post("repo_add_invalid", "/repos/add", {"save-repo": "1", "id": "", "name": "", "uri": ""})
    post(
        "ldap_post",
        "/ldap/configuration",
        {
            "save-ldap-config": "1",
            "ldap_activated": "y",
            "server_host": "127.0.0.1",
            "server_port": "1",
            "bind_dn": "cn=admin,dc=example,dc=org",
            "bind_password": "x",
            "base_dn": "dc=example,dc=org",
            "users_dn": "ou=users",
            "groups_dn": "ou=groups",
            "user_rdn_attr": "uid",
            "user_login_attr": "uid",
            "user_object_filter": "(objectclass=person)",
            "group_object_filter": "(objectclass=group)",
        },
    )
    get("ldap2", "/ldap/configuration")


def ldap_login():
    get("logout", "/logout")
    post("ldap_login", "/login", {"login": "1", "ldap": "1", "username": "alice", "password": "x"})
    post("ldap_login2", "/login", {"login": "1", "ldap": "1", "username": "alice", "password": "x"})
    post("login_again", "/login", {"login": "1", "username": "admin", "password": PWD})


def cleanup():
    get("project_remove", "/projects/remove/1")
    get("projects3", "/projects")


steps = [first_run, pages, rules, project_and_scan, admin, ldap_login]
if os.environ.get("KEEP_DATA") != "1":
    steps.append(cleanup)
for s in steps:
    print(f"--- {s.__name__}", flush=True)
    step(s)

with open(OUT + "-log.json", "w") as fh:  # outside out/: holds sizes, not compared
    json.dump(log, fh, indent=1)
print(
    "DONE",
    sum(1 for e in log if e.get("status", 0) >= 500),
    "x 5xx,",
    sum(1 for e in log if "exception" in e),
    "exceptions",
)
