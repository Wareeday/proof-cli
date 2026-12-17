from proof.git_engine import parse_unified_diff
from proof.secrets_engine import scan_secrets
from proof.security_engine import scan_security

SAMPLE_DIFF_SQLI = """diff --git a/app.py b/app.py
index e69de29..4b825dc 100644
--- a/app.py
+++ b/app.py
@@ -1,0 +2,3 @@
+def search(request):
+    name = request.GET['name']
+    cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")
"""

SAMPLE_DIFF_SECRET = """diff --git a/config.py b/config.py
index e69de29..4b825dc 100644
--- a/config.py
+++ b/config.py
@@ -1,0 +2,1 @@
+AWS_KEY = "AKIAABCDEFGHIJKLMNOP"
"""

SAMPLE_DIFF_CLEAN = """diff --git a/app.py b/app.py
index e69de29..4b825dc 100644
--- a/app.py
+++ b/app.py
@@ -1,0 +2,2 @@
+def add(a, b):
+    return a + b
"""


def test_detects_sql_injection():
    parsed = parse_unified_diff(SAMPLE_DIFF_SQLI)
    findings = scan_security(parsed)
    assert any(f.id.startswith("sec-sqli") for f in findings)
    assert findings[0].file == "app.py"
    assert findings[0].line is not None


def test_detects_hardcoded_aws_key():
    parsed = parse_unified_diff(SAMPLE_DIFF_SECRET)
    findings = scan_secrets(parsed)
    assert any("AWS" in f.title for f in findings)


def test_clean_diff_has_no_findings():
    parsed = parse_unified_diff(SAMPLE_DIFF_CLEAN)
    assert scan_security(parsed) == []
    assert scan_secrets(parsed) == []


def test_placeholder_secret_assignments_ignored_while_real_values_flagged():
    placeholders = parse_unified_diff(
        """diff --git a/.env.example b/.env.example
index e69de29..4b825dc 100644
--- a/.env.example
+++ b/.env.example
@@ -1,0 +2,4 @@
+password = "changeme"
+api_key = "your-key-here"
+token = "example-token"
+secret = "<your-secret>"
"""
    )
    assert scan_secrets(placeholders) == []

    real = parse_unified_diff(
        """diff --git a/config.py b/config.py
index e69de29..4b825dc 100644
--- a/config.py
+++ b/config.py
@@ -1,0 +2,2 @@
+api_key = "K9mXpL8vQ4zR7tN2w"
"""
    )
    findings = scan_secrets(real)
    assert len(findings) == 1
    assert "Hardcoded secret" in findings[0].title
