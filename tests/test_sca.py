"""SCA (owasp-depscan 6 + cdxgen): report parsing, depscan environment, real scan.

The parsing tests use a small VDR modelled on real depscan 6.3 output and always run.
The end-to-end scan needs depscan, cdxgen and an already downloaded vulnerability
database (about 4.6 GB): it uses VDB_HOME, else /var/lib/grepmarx/vdb (devcontainer),
and is skipped when none is found (download one with
``depscan-vdb download --scope app``, VDB_HOME pointing to the target folder).
"""

from __future__ import annotations

import copy
import os
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

# --- parsing ------------------------------------------------------------------

LODASH = "pkg:npm/lodash@4.17.4"
BABEL = "pkg:npm/%40babel/traverse@7.22.0"

# depscan 6 VDR: "description" is a title and "detail" the markdown text, the affected
# version is a range, insights are joined by a literal backslash + "n", components
# carry no properties (they are in the SBOM)
SAMPLE_VDR: dict = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "components": [
        {"name": "lodash", "version": "4.17.4", "purl": LODASH, "bom-ref": LODASH},
        {
            "group": "@babel",
            "name": "traverse",
            "version": "7.22.0",
            "purl": BABEL,
            "bom-ref": BABEL,
        },
    ],
    "vulnerabilities": [
        {
            "id": "CVE-2021-23337",
            "bom-ref": f"CVE-2021-23337/{LODASH}",
            "affects": [
                {
                    "ref": LODASH,
                    "versions": [
                        {"range": "vers:npm/<4.17.21", "status": "affected"},
                        {"version": "4.17.21", "status": "unaffected"},
                    ],
                }
            ],
            "recommendation": "Update to version 4.17.21.",
            "source": {"url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23337", "name": "NVD"},
            "advisories": [
                {
                    "title": "GitHub Advisory GHSA-35jh-r3h4-6jhm",
                    "url": "https://github.com/advisories/GHSA-35jh-r3h4-6jhm",
                },
                {
                    "title": "CVE-2021-23337",
                    "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
                },
            ],
            "cwes": [77, 94],
            "description": "Command Injection in lodash",
            "detail": "# Command Injection in lodash\n`lodash` versions prior to 4.17.21 are vulnerable.",
            "ratings": [
                {
                    "method": "CVSSv31",
                    "severity": "high",
                    "score": 7.2,
                    "vector": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
                }
            ],
            "analysis": {
                "state": "in_triage",
                "detail": 'Dependency Tree: ["pkg:npm/demo@1.0.0", "pkg:npm/lodash@4.17.4"]',
            },
            "properties": [
                {"name": "depscan:prioritized", "value": "true"},
                {
                    "name": "depscan:insights",
                    "value": "Endpoint-Reachable and Exploitable\\nHas PoC\\nUsed in 2 locations",
                },
            ],
        },
        {
            # Minimal entry: no ratings, analysis, advisories, CWEs or insights
            "id": "GHSA-67hx-6x53-jw92",
            "bom-ref": f"GHSA-67hx-6x53-jw92/{BABEL}",
            "affects": [
                {"ref": BABEL, "versions": [{"range": "vers:npm/<7.23.2", "status": "affected"}]}
            ],
            "description": "Babel vulnerable to arbitrary code execution",
            "properties": [{"name": "depscan:prioritized", "value": "false"}],
        },
    ],
}

SAMPLE_SBOM: dict = {
    "components": [
        {
            "bom-ref": LODASH,
            "properties": [
                {
                    "name": "SrcFile",
                    "value": "/srv/data/projects/7/snapshots/3/extract/web/package-lock.json",
                },
                {
                    "name": "ResolvedUrl",
                    "value": "https://registry.npmjs.org/lodash/-/lodash-4.17.4.tgz",
                },
            ],
        },
        {"bom-ref": BABEL, "properties": [{"name": "SrcFile", "value": "package-lock.json"}]},
    ]
}


@pytest.fixture
def loaded(app) -> dict:
    """SAMPLE_VDR (with the SBOM properties merged) loaded by load_sca_scan_results(),
    on a stand-in analysis: VulnerableDependency objects by id, never added to a session."""
    from app.analysis.util import load_sca_scan_results, merge_sbom_properties

    vdr = copy.deepcopy(SAMPLE_VDR)
    merge_sbom_properties(vdr, SAMPLE_SBOM)
    snapshot = SimpleNamespace(extract_path="data/projects/7/snapshots/3/extract")
    analysis = SimpleNamespace(id=0, snapshot=snapshot, vulnerable_dependencies=None)
    with app.app_context():
        load_sca_scan_results(analysis, [vdr])
    return {dep.common_id: dep for dep in analysis.vulnerable_dependencies}


def test_vdr_dependency_fields(loaded) -> None:
    dep = loaded["CVE-2021-23337"]
    assert (dep.pkg_type, dep.pkg_ref, dep.pkg_name) == ("npm", "lodash", "lodash")
    assert (dep.version, dep.fix_version) == ("4.17.4", "4.17.21")  # version from the purl
    assert (dep.severity, dep.cvss_score, dep.cvss_version) == ("high", 7.2, "CVSSv31")
    assert dep.cwes == "77,94"
    assert dep.source == "https://nvd.nist.gov/vuln/detail/CVE-2021-23337"
    assert dep.recommendation == "Update to version 4.17.21."
    assert dep.description.startswith("# Command Injection in lodash\n")  # "detail", not the title
    assert dep.dependency_tree == "demo@1.0.0,lodash@4.17.4"
    assert dep.source_files == "web/package-lock.json,"  # extract path stripped
    assert dep.prioritized is True
    assert [a.title for a in dep.advisories] == [
        "GitHub Advisory GHSA-35jh-r3h4-6jhm",
        "CVE-2021-23337",
    ]


def test_vdr_scoped_package_and_missing_fields(loaded) -> None:
    dep = loaded["GHSA-67hx-6x53-jw92"]
    assert (dep.pkg_type, dep.pkg_ref, dep.pkg_name) == ("npm", "@babel/traverse", "traverse")
    assert (dep.version, dep.fix_version) == ("7.22.0", "")
    assert (dep.severity, dep.cvss_score, dep.cvss_version) == ("N/A", "N/A", "N/A")
    assert dep.description == "Babel vulnerable to arbitrary code execution"
    assert (dep.cwes, dep.recommendation, dep.dependency_tree) == ("", "", None)
    assert dep.source_files == "package-lock.json,"
    assert dep.prioritized is False and dep.advisories == []
    assert dep.reachable is False and dep.direct_usage is False


def test_vdr_insights(loaded) -> None:
    dep = loaded["CVE-2021-23337"]
    set_insights = {
        key
        for key in (
            "reachable_and_Exploitable",
            "has_PoC",
            "direct_usage",
            "reachable",
            "exploitable",
            "direct_dep",
        )
        if getattr(dep, key)
    }
    # Exact matching: "Reachable and Exploitable" sets neither "Reachable" nor "Exploitable"
    assert set_insights == {"reachable_and_Exploitable", "has_PoC", "direct_usage"}


@pytest.mark.parametrize(
    "value, expected",
    [
        ("Indirect dependency", {"indirect_dependency"}),
        (
            "Direct dependency\\nKnown Exploits\\nVendor Confirmed",
            {"direct_dep", "known_exploit", "vendor_confirmed"},
        ),
        ("Used in 1 location\nEndpoint-Reachable", {"direct_usage", "reachable"}),
        ("Endpoint-Reachable Bounty target\\nMalicious", {"reachable_Bounty_target", "malicious"}),
        ("Not maintained\\nVendor alpine\\nDeployed dependency", set()),
        ("", set()),
    ],
)
def test_parse_insights(value: str, expected: set[str]) -> None:
    from app.analysis.util import parse_insights
    from app.constants import INSIGHTS_MAPPING

    insights = parse_insights(value)
    assert insights.keys() == INSIGHTS_MAPPING.keys()
    assert {key for key, flag in insights.items() if flag} == expected


def test_depscan_environment(monkeypatch, workdir) -> None:
    from app.analysis.util import depscan_environment

    monkeypatch.setenv("VIRTUAL_ENV", "/opt/venv")
    monkeypatch.setenv("CONDA_PREFIX", "/opt/conda")
    monkeypatch.delenv("VDB_HOME", raising=False)
    env = depscan_environment()
    # cdxgen would otherwise list grepmarx's own Python packages
    assert "VIRTUAL_ENV" not in env and "CONDA_PREFIX" not in env
    assert env["VDB_HOME"] == os.path.join(os.getcwd(), "data", "vdb")
    assert env["PATH"] == os.environ["PATH"]
    monkeypatch.setenv("VDB_HOME", "/somewhere/vdb")
    assert depscan_environment()["VDB_HOME"] == "/somewhere/vdb"


# --- real scan ----------------------------------------------------------------


def _vdb_home() -> str | None:
    """An already downloaded vulnerability database, or None."""
    for folder in (os.environ.get("VDB_HOME"), "/var/lib/grepmarx/vdb"):
        if folder and Path(folder, "data.vdb6").is_file():
            return folder
    return None


@pytest.fixture(scope="session")
def sca_project(app, client, rule_pack_id, create_project, db_context) -> dict[str, int]:
    """Sample project (requirements.txt: flask==0.12) scanned once with SCA only (the
    scan form requires a rule pack even without SAST)."""
    from app.constants import DEPSCAN

    if not (shutil.which(DEPSCAN) and shutil.which("cdxgen")):
        pytest.skip("depscan / cdxgen not found")
    vdb_home = _vdb_home()
    if not vdb_home:
        pytest.skip("no vulnerability database: set VDB_HOME (see the module docstring)")
    from app import db
    from app.constants import STATUS_FINISHED
    from app.projects.models import Project

    # Never download during the tests (depscan refreshes a vdb older than VDB_AGE_HOURS)
    saved = {key: os.environ.get(key) for key in ("VDB_HOME", "VDB_AGE_HOURS")}
    os.environ.update(VDB_HOME=vdb_home, VDB_AGE_HOURS="1000000")
    try:
        project_id = create_project("sca")
        response = client.post(
            "/analysis/scans/launch",
            data={
                "project_id": str(project_id),
                "rule_packs": [str(rule_pack_id)],
                "scans": ["SCA"],
            },
        )
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    assert response.status_code == 302, response.get_data(as_text=True)[:2000]
    with db_context():
        project = db.session.get(Project, project_id)
        assert project.status == STATUS_FINISHED, project.error_message
        analysis_id = project.latest_analysis.id
    return {"project_id": project_id, "analysis_id": analysis_id}


def test_sca_scan_finds_flask_vulnerability(sca_project, workdir, db_context) -> None:
    from app import db
    from app.analysis.models import Analysis, VulnerableDependency

    with db_context():
        analysis = db.session.get(Analysis, sca_project["analysis_id"])
        reports = workdir / analysis.reports_path
        extract = workdir / analysis.snapshot.extract_path
    assert list(reports.glob("sbom-*.vdr.json")), "no VDR written: see the scan log"
    with db_context():
        deps = VulnerableDependency.query.filter_by(analysis_id=sca_project["analysis_id"]).all()
        by_id = {dep.common_id: dep for dep in deps}
        assert "CVE-2023-30861" in by_id  # flask < 2.2.5 session cookie disclosure
        dep = by_id["CVE-2023-30861"]
        assert (dep.pkg_type, dep.pkg_name, dep.version) == ("pypi", "flask", "0.12")
        assert dep.source_files == "requirements.txt,"
        assert dep.advisories
        # Only the uploaded project's packages: no grepmarx dependency picked up from
        # the running virtualenv, nothing installed (no transitive dependencies)
        assert {dep.pkg_name for dep in deps} == {"flask"}
    assert (extract / "requirements.txt").is_file()
    assert not (extract / "node_modules").exists()


def test_sca_dependencies_pages(client, sca_project, db_context) -> None:
    from app.analysis.models import VulnerableDependency

    analysis_id = sca_project["analysis_id"]
    assert client.get(f"/projects/{sca_project['project_id']}").status_code == 200
    page = client.get(f"/analysis/dependencies/{analysis_id}").get_data(as_text=True)
    assert "CVE-2023-30861" in page
    with db_context():
        dep_id = (
            VulnerableDependency.query.filter_by(
                analysis_id=analysis_id, common_id="CVE-2023-30861"
            )
            .one()
            .id
        )
    details = client.get(f"/analysis/dependencies/details/{dep_id}")
    assert details.status_code == 200
    assert "flask" in details.get_data(as_text=True).lower()
    csv = client.get(f"/analysis/{analysis_id}/dependencies/export/csv")
    assert "CVE-2023-30861" in csv.get_data(as_text=True)
