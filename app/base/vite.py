"""
Copyright (c) 2021 - present Orange Cyberdefense

Frontend files built into app/base/static/dist/ by `npm run build`, for the templates:
``{{ vite_asset("src/pages/<page>.ts") }}`` writes the stylesheet links and the script tag
of a page entry (frontend/src/), with the libraries it imports. Bundle file names carry a
content hash (cacheable forever); Vite's manifest maps each source entry to its file, its
stylesheets and the shared chunks it imports.

The manifest is read again when it changes, so `npm run watch` rebuilds show up without
restarting the app.
"""

from __future__ import annotations

import json
import os
from typing import Any

from markupsafe import Markup, escape

DIST_DIR = os.path.join(os.path.dirname(__file__), "static", "dist")
MANIFEST_PATH = os.path.join(DIST_DIR, ".vite", "manifest.json")
DIST_URL = "/static/dist/"

# (modification time, parsed manifest)
_cache: tuple[int, dict[str, dict[str, Any]]] | None = None


class ViteManifestError(RuntimeError):
    """The frontend isn't built, or a file isn't in the build."""


def _manifest() -> dict[str, dict[str, Any]]:
    global _cache
    try:
        mtime = os.stat(MANIFEST_PATH).st_mtime_ns
    except FileNotFoundError:
        raise ViteManifestError(
            f"{MANIFEST_PATH} not found: build the frontend (npm ci && npm run build)"
        ) from None
    if _cache is None or _cache[0] != mtime:
        with open(MANIFEST_PATH, encoding="utf-8") as file:
            _cache = (mtime, json.load(file))
    return _cache[1]


def _chunks(manifest: dict[str, dict[str, Any]], key: str, seen: set[str]) -> list[str]:
    """Chunks an entry imports, recursively, each once: imported chunks before their importer."""
    chunks = []
    for chunk in manifest[key].get("imports", []):
        if chunk not in seen:
            seen.add(chunk)
            chunks += [*_chunks(manifest, chunk, seen), chunk]
    return chunks


def vite_asset(entry: str) -> Markup:
    """Tags of a page entry (path relative to frontend/, as in vite.config.ts), for the
    page's ``<head>``: ``<link rel="stylesheet">`` for the stylesheets of the entry and of
    the chunks it imports (in import order), ``<link rel="modulepreload">`` for these chunks,
    then the entry's ``<script type="module">`` (deferred: runs once the page is parsed)."""
    manifest = _manifest()
    if entry not in manifest:
        raise ViteManifestError(f"{entry!r} isn't an entry of the frontend build")
    chunks = _chunks(manifest, entry, set())
    stylesheets = [css for key in [*chunks, entry] for css in manifest[key].get("css", [])]
    tags = [
        *(f'<link rel="stylesheet" href="{escape(DIST_URL + css)}">' for css in stylesheets),
        *(
            f'<link rel="modulepreload" href="{escape(DIST_URL + manifest[chunk]["file"])}">'
            for chunk in chunks
        ),
        f'<script type="module" src="{escape(DIST_URL + manifest[entry]["file"])}"></script>',
    ]
    return Markup("\n".join(tags))
