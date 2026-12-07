"""Sample data shared by the fixtures and the tests: accounts, rule, uploaded project."""

ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = "Passw0rd-123"

# Opengrep rule used by the scan tests: matches the eval() call in SAMPLE_PROJECT_FILES
SAMPLE_RULE_ID = "grepmarx-test-eval"
SAMPLE_RULE = f"""rules:
  - id: {SAMPLE_RULE_ID}
    languages: [python]
    message: Use of eval
    severity: ERROR
    pattern: eval(...)
    metadata:
      cwe: ["CWE-95: Eval Injection"]
      owasp: ["A03:2021 - Injection"]
      impact: HIGH
"""

# Source files of the uploaded sample project. test/skip.py also matches the rule,
# but /test/ is in the scan's ignore list, so it must not be reported.
SAMPLE_PROJECT_FILES: dict[str, bytes] = {
    "src/app.py": b"import os\n\ndef run(x):\n    return eval(x)\n\nprint(run(input()))\n",
    "src/lib.py": "# -*- coding: latin-1 -*-\nNAME = 'café'\n".encode("latin-1"),
    "requirements.txt": b"flask==0.12\n",
    "test/skip.py": b"eval('1')\n",
}
SCAN_IGNORE_LIST = "/test/\n.min.js"
