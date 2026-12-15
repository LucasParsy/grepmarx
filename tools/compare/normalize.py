"""Normalization of responses before diffing, shared by harness.py and crawl.py.

Dates, CSRF tokens and hashes vary between two runs of the same code: they are replaced
by placeholders. Zip files (source archives, xlsx) are compared by the hash of each entry.
"""

import hashlib
import io
import re
import zipfile

NORM = [
    (re.compile(r'name="csrf_token"[^>]*>'), "CSRF"),
    (re.compile(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}([.,]\d+)?"), "DATETIME"),
    (re.compile(r"\d{4}-\d{2}-\d{2}"), "DATE"),
    (re.compile(r"\d{2}:\d{2}:\d{2}"), "TIME"),
    (
        re.compile(r"\d{1,2} [A-Z][a-z]+, \d{4} \d{2}:\d{2}"),
        "HUMANDATE",
    ),  # "7 December, 2026 15:22"
    (re.compile(r"sha256:[0-9a-f]+|[0-9a-f]{64}"), "SHA"),
]
# Zip entries holding only a creation date (xlsx document properties)
ZIP_IGNORED_ENTRIES = {"docProps/core.xml"}


def normalized(data: bytes, content_type: str) -> tuple[str, str]:
    """Return (extension, text) to compare: dates normalized, zips listed by entry hash.

    The extension is ".zip.txt" for zips, ".txt" for text and ".bin" (with an empty text)
    for other binary content, which is then compared byte for byte.
    """
    if data.startswith(b"PK\x03\x04"):  # zip, xlsx: list entries with a hash of their content
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            lines = [
                f"{info.filename} {hashlib.sha256(archive.read(info)).hexdigest()}"
                for info in sorted(archive.infolist(), key=lambda i: i.filename)
                if info.filename not in ZIP_IGNORED_ENTRIES
            ]
        return ".zip.txt", "\n".join(lines) + "\n"
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return ".bin", ""
    for rx, rep in NORM:
        text = rx.sub(rep, text)
    return ".txt", text
