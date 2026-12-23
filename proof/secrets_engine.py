"""Detects hardcoded secrets and credentials introduced in a diff."""

from __future__ import annotations

import re
from typing import Dict, List

from .git_engine import FileDiff
from .models import Category, Finding, Severity

SECRET_PATTERNS = [
    ("AI provider key", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{24,}"), Severity.CRITICAL),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"), Severity.CRITICAL),
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), Severity.CRITICAL),
    (
        "AWS Secret Access Key",
        re.compile(r"""(?i)aws_secret_access_key\s*[:=]\s*['"][A-Za-z0-9/+=]{40}['"]"""),
        Severity.CRITICAL,
    ),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), Severity.HIGH),
    ("Stripe Live Secret Key", re.compile(r"\bsk_live_[0-9a-zA-Z]{20,}\b"), Severity.CRITICAL),
    ("GitHub Token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{20,}\b"), Severity.CRITICAL),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), Severity.HIGH),
    ("Private Key Block", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----"), Severity.CRITICAL),
    (
        "JWT-looking Secret",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        Severity.MEDIUM,
    ),
    (
        "Hardcoded Password/Secret Assignment",
        re.compile(r"""(?i)\b(password|passwd|secret|api_key|apikey|token)\s*[:=]\s*['"]([^'"\s]{6,})['"]"""),
        Severity.HIGH,
    ),
]

_PLACEHOLDER_VALUES = frozenset({
    "changeme",
    "change-me",
    "change_me",
    "replace-me",
    "replace_me",
    "placeholder",
    "your-key-here",
    "your_key_here",
    "your-api-key",
    "your_api_key",
    "your-token-here",
    "your_token_here",
    "your-secret-here",
    "your_secret_here",
    "example-token",
    "example_token",
    "example-key",
    "example_key",
    "example-secret",
    "example_secret",
    "dummy-token",
    "dummy_token",
    "dummy-secret",
    "dummy_secret",
})


def _is_placeholder_secret(value: str) -> bool:
    low = value.strip().lower()
    if low in _PLACEHOLDER_VALUES:
        return True
    if low.startswith(("your-", "your_", "<your", "${")):
        return True
    return len(set(low)) == 1 and low[0] in ("x", "*", "0")


def scan_secrets(parsed_diff: Dict[str, FileDiff]) -> List[Finding]:
    findings: List[Finding] = []
    counter = 0

    for path, file_diff in parsed_diff.items():
        for diff_line in file_diff.added_lines:
            for name, pattern, severity in SECRET_PATTERNS:
                match = pattern.search(diff_line.content)
                if match:
                    if (
                        name == "Hardcoded Password/Secret Assignment"
                        and match.lastindex
                        and match.lastindex >= 2
                        and _is_placeholder_secret(match.group(2))
                    ):
                        continue
                    counter += 1
                    findings.append(
                        Finding(
                            id=f"secret-{counter}",
                            title=f"Hardcoded secret: {name}",
                            category=Category.SECRET,
                            severity=severity,
                            confidence=90,
                            file=path,
                            line=diff_line.line_no,
                            claim="This line introduces a hardcoded credential into source control.",
                            evidence=[
                                f"Pattern matched: {name}.",
                                "Secrets committed to git history remain recoverable even after later removal.",
                            ],
                            source="secret",
                            remediation=(
                                "Move this value to an environment variable or a secret manager, "
                                "then rotate the exposed credential immediately."
                            ),
                        )
                    )
                    break  # one match reported per line is enough
    return findings
