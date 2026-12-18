"""
Copyright (c) 2021 - present Orange Cyberdefense

Script tags of the Vite bundles (frontend/src/*.ts, built into app/base/static/dist/ by
`npm run build`), for the templates: ``{{ vite_asset("src/common.ts") }}``.

Bundle file names carry a content hash (cacheable forever); Vite's manifest maps each
source entry to its file and the shared chunks it imports. The manifest is read again
when it changes, so `npm run watch` rebuilds show up without restarting the app.
"""

from __future__ import annotations

import json
import os
from typing import Any

from markupsafe import Markup, escape

DIST_DIR = os.path.join(os.path.dirname(__file__), "static", "dist")
MANIFEST_PATH = os.path.join(DIST_DIR, ".vite", "manifest.json")
DIST_URL = "/static/dist/"

_cache: dict[str, Any] = {"mtime": None, "manifest": {}}


class ViteManifestError(RuntimeError):
    """The frontend isn't built, or an entry isn't in the build."""


def _manifest() -> dict[str, dict[str, Any]]:
    try:
        mtime = os.stat(MANIFEST_PATH).st_mtime_ns
    except FileNotFoundError:
        raise ViteManifestError(
            f"{MANIFEST_PATH} not found: build the frontend (npm ci && npm run build)"
        ) from None
    if mtime != _cache["mtime"]:
        with open(MANIFEST_PATH, encoding="utf-8") as file:
            _cache["manifest"] = json.load(file)
        _cache["mtime"] = mtime
    return _cache["manifest"]


def _imports(manifest: dict[str, dict[str, Any]], key: str, seen: set[str]) -> list[str]:
    """Files of the chunks an entry imports, recursively, each once."""
    files = []
    for chunk in manifest[key].get("imports", []):
        if chunk not in seen:
            seen.add(chunk)
            files += [manifest[chunk]["file"], *_imports(manifest, chunk, seen)]
    return files


def vite_asset(entry: str) -> Markup:
    """``<script type="module">`` of a bundle entry (path relative to frontend/, as in
    vite.config.ts), with ``modulepreload`` links for the chunks it imports."""
    manifest = _manifest()
    if entry not in manifest:
        raise ViteManifestError(f"{entry!r} isn't an entry of the frontend build")
    tags = [
        f'<link rel="modulepreload" href="{escape(DIST_URL + file)}">'
        for file in _imports(manifest, entry, set())
    ]
    tags.append(
        f'<script type="module" src="{escape(DIST_URL + manifest[entry]["file"])}"></script>'
    )
    return Markup("\n".join(tags))
