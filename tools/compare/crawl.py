"""Visit every page reachable from "/" and save the normalized responses, for diffing.

Unlike harness.py, which creates its data as it goes, the crawler only reads: it renders
whatever the database and data/ already hold, by following the links of each page, so the
same data can be rendered by two versions of the code (see upgrade-check.sh).

    python crawl.py <out_dir>        (from a copy of the application, like harness.py)

Links are the internal href="/..." of each page, plus the URLs the page scripts build from
function calls (JS_LINKS). GET routes that change something (DENY) are never followed.
The session is that of the user CRAWL_USER_ID (default 1: the admin created by harness.py).

Output: one normalized file per URL in <out_dir>, and <out_dir>/index.json mapping each
URL to its status and file. Environment: DATABASE_URL (required), CRAWL_MAX_PAGES
(default 400).
"""

import html
import json
import os
import re
import sys
import warnings
from collections import deque

warnings.simplefilter("default")
sys.path.insert(0, os.getcwd())
from normalize import normalized

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)
MAX_PAGES = int(os.environ.get("CRAWL_MAX_PAGES", "400"))
USER_ID = os.environ.get("CRAWL_USER_ID", "1")

HREF = re.compile(r'href="(/[^"#]*)')
# Page scripts that fetch a URL from an id: function name -> URL prefix
JS_LINKS = {
    "ajaxOccurenceCode": "/analysis/codeview/",
    "ajaxOccurenceDetails": "/analysis/occurence_details/",
    "ajaxVulnerableDependencyDetails": "/analysis/dependencies/details/",
    "ajaxRuleDetails": "/rules/details/",
    "ajaxInspExcerpt": "/analysis/inspector/excerpt/",
    "ajaxInspDetails": "/analysis/inspector/occurence/",
}
JS_CALL = re.compile(r"\b(" + "|".join(JS_LINKS) + r")\((?:[^(),]*,\s*)?['\"]?(\d+)['\"]?\s*\)")
# GET routes with side effects
DENY = re.compile(
    r"/(remove|stop|pull|approve|sync|logout|switch-theme|delete)(/|$|\?)|save_status"
)

from run import app

app.config["TESTING"] = False
app.config["PROPAGATE_EXCEPTIONS"] = False  # a crash gives a 500, the crawl goes on
client = app.test_client()
with client.session_transaction() as session:
    session["_user_id"] = USER_ID
    session["_fresh"] = True


def links(page: str) -> list[str]:
    """Internal URLs found in a page, in order of appearance."""
    found = [html.unescape(url) for url in HREF.findall(page)]
    found += [JS_LINKS[name] + ident for name, ident in JS_CALL.findall(page)]
    return [url for url in found if not url.startswith("/static/") and not DENY.search(url)]


WORKBENCH = re.compile(r"^/analysis/workbench/(\d+)$")


def workbench_links(url: str) -> list[str]:
    """Code views and details of the rows a workbench page's script loads (results endpoint)."""
    match = WORKBENCH.match(url)
    if match is None:
        return []
    response = client.post(f"/analysis/{match.group(1)}/results/rows", json={"limit": 5000})
    if response.status_code != 200 or not response.is_json:
        return []
    return [
        f"{prefix}{row['id']}"
        for row in response.json["rows"]
        for prefix in ("/analysis/codeview/", "/analysis/occurence_details/")
    ]


def file_name(url: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", url).strip("_") or "root"


index: dict[str, dict] = {}
queue = deque(["/"])
seen = {"/"}
while queue and len(index) < MAX_PAGES:
    url = queue.popleft()
    response = client.get(url)
    ext, text = normalized(response.data, response.headers.get("Content-Type", ""))
    name = file_name(url) + ext
    with open(os.path.join(OUT, name), "wb" if ext == ".bin" else "w") as fh:
        fh.write(response.data if ext == ".bin" else text)
    index[url] = {"status": response.status_code, "file": name}
    flag = "   <<<<<<" if response.status_code >= 500 else ""
    print(f"{response.status_code} {url}{flag}", flush=True)
    found = (links(text) if ext == ".txt" else []) + workbench_links(url)
    location = response.headers.get("Location", "")
    if location.startswith("/"):
        found.insert(0, location)
    for link in found:
        if link not in seen:
            seen.add(link)
            queue.append(link)

with open(os.path.join(OUT, "index.json"), "w") as fh:
    json.dump(index, fh, indent=1, sort_keys=True)
errors = sum(1 for entry in index.values() if entry["status"] >= 500)
print(f"CRAWLED {len(index)} pages, {errors} x 5xx" + (" (page limit reached)" if queue else ""))
