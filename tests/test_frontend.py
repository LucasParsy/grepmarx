"""Frontend bundles (frontend/src/*.ts, built by Vite): the templates' script tags
(app.base.vite.vite_asset) point to files that are served. The build itself runs before
the session (conftest), when its sources changed.
"""

from __future__ import annotations

import json
import re

import pytest

ENTRIES = ("src/common.ts", "src/workbench.ts")


@pytest.mark.parametrize("entry", ENTRIES)
def test_entry_tags_are_served(app, client, entry) -> None:
    """Each entry's module script and its preloaded chunks exist, with hashed names."""
    from app.base.vite import vite_asset

    tags = str(vite_asset(entry))
    urls = re.findall(r'(?:src|href)="([^"]+)"', tags)
    assert tags.count('<script type="module"') == 1 and urls[-1].endswith(".js")
    assert all(re.search(r"^/static/dist/assets/[\w-]+-[\w-]{8}\.js$", url) for url in urls), urls
    for url in urls:
        response = client.get(url)
        assert response.status_code == 200 and "javascript" in response.content_type, url


def test_pages_load_the_common_bundle(client) -> None:
    from app.base.vite import vite_asset

    page = client.get("/dashboard").get_data(as_text=True)
    assert str(vite_asset("src/common.ts")) in page
    assert "grepmarx-common.js" not in page


def test_manifest_errors(app, tmp_path, monkeypatch) -> None:
    from app.base import vite

    with pytest.raises(vite.ViteManifestError, match="isn't an entry"):
        vite.vite_asset("src/nope.ts")
    # A changed manifest is read again (npm run watch)
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"src/x.ts": {"file": "assets/x-12345678.js"}}))
    monkeypatch.setattr(vite, "MANIFEST_PATH", str(manifest))
    assert 'src="/static/dist/assets/x-12345678.js"' in vite.vite_asset("src/x.ts")
    monkeypatch.setattr(vite, "MANIFEST_PATH", str(tmp_path / "missing.json"))
    with pytest.raises(vite.ViteManifestError, match="npm run build"):
        vite.vite_asset("src/common.ts")
