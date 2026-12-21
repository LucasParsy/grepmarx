"""Frontend bundles (frontend/src/, built by Vite): the templates' tags
(app.base.vite.vite_asset) point to files that are served, stylesheets included, with the
fonts they reference; page data reaches the page scripts. The build itself runs before the
session (conftest), when its sources changed.
"""

from __future__ import annotations

import json
import re

import pytest

ENTRIES = ("src/common.ts", "src/pages/workbench.ts", "src/pages/dependencies.ts")


@pytest.mark.parametrize("entry", ENTRIES)
def test_entry_tags_are_served(app, client, entry) -> None:
    """Each entry's stylesheets, preloaded chunks and module script exist, with hashed
    names; the script comes last."""
    from app.base.vite import vite_asset

    tags = str(vite_asset(entry))
    urls = re.findall(r'(?:src|href)="([^"]+)"', tags)
    assert tags.count('<script type="module"') == 1 and urls[-1].endswith(".js")
    assert any(url.endswith(".css") for url in urls)
    for url in urls:
        assert re.search(r"^/static/dist/assets/[\w-]+-[\w-]{8}\.(js|css)$", url), url
        response = client.get(url)
        kind = "css" if url.endswith(".css") else "javascript"
        assert response.status_code == 200 and kind in response.content_type, url


def test_page_entry_imports_common(app) -> None:
    """A page entry brings the common bundle (libraries, styles): its stylesheets come first."""
    from app.base.vite import vite_asset

    common = re.findall(r'href="([^"]+\.css)"', str(vite_asset("src/common.ts")))
    page = re.findall(r'href="([^"]+\.css)"', str(vite_asset("src/pages/dependencies.ts")))
    assert common and page[: len(common)] == common and len(page) > len(common)


def test_stylesheet_fonts_are_served(app, client) -> None:
    """Fonts referenced by the libraries' stylesheets (Font Awesome, Devicon) are built."""
    from app.base.vite import vite_asset

    css_url = re.findall(r'href="([^"]+\.css)"', str(vite_asset("src/common.ts")))[0]
    css = client.get(css_url).get_data(as_text=True)
    fonts = set(re.findall(r"url\(([^)\"'?#]+\.(?:woff2?|ttf))[?#)]", css))
    assert any("fa-solid-900" in font for font in fonts) and any("devicon" in f for f in fonts)
    for font in fonts:
        assert client.get(font).status_code == 200, font


def test_pages_load_their_bundle(client) -> None:
    """A page loads its own entry, or the common one; only once, in the <head>."""
    from app.base.vite import vite_asset

    for url, entry in [("/dashboard", "src/pages/dashboard.ts"), ("/repos", "src/common.ts")]:
        page = client.get(url).get_data(as_text=True)
        head = page.split("</head>")[0]
        assert str(vite_asset(entry)) in head and page.count('<script type="module"') == 1, url


@pytest.mark.parametrize("url", ["/projects", "/login"])
def test_parser_waits_for_the_stylesheets(client, anonymous_client, url) -> None:
    """A classic script follows every stylesheet of the <head>: without it, Firefox may show
    the page unstyled while they load (module scripts don't block the parser)."""
    page = (anonymous_client if url == "/login" else client).get(url).get_data(as_text=True)
    head = page.split("</head>")[0]
    assert head.rindex("<script>0</script>") > head.rindex('rel="stylesheet"')
    assert 'rel="stylesheet"' not in page.split("</head>")[1]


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


def test_flash_messages(app, client) -> None:
    """Flash messages are rendered for common.ts (toasts): text escaped, Markup kept."""
    from markupsafe import Markup

    with client.session_transaction() as session:
        session["_flashes"] = [
            ("success", "<b>saved</b>"),
            ("warning", Markup("<b>Title</b><br>line")),
        ]
    page = client.get("/projects").get_data(as_text=True)
    assert '<div class="d-none" data-flash="success">&lt;b&gt;saved&lt;/b&gt;</div>' in page
    assert '<div class="d-none" data-flash="warning"><b>Title</b><br>line</div>' in page
