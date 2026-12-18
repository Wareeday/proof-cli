"""Opt-in lookup of pinned dependencies in OSV."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import List, Optional, Tuple

import requests
from cvss import CVSS2, CVSS3, CVSS4
from cvss.exceptions import CVSSError

from .models import Category, Finding, Severity

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{id}"
TIMEOUT_SECONDS = 8


def _parse_requirements_txt(path: Path) -> List[Tuple[str, str]]:
    packages = []
    for line in path.read_text(errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        match = re.match(
            r"^([A-Za-z0-9_.\-]+)(?:\[[A-Za-z0-9_.,\-\s]+\])?\s*==\s*([A-Za-z0-9_.\-+!]+)(?:\s*(?:;|#).*)?$",
            line,
        )
        if match:
            packages.append((match.group(1), match.group(2)))
    return packages


def _manifest(root: Path, *names: str) -> Path:
    for name in names:
        path = root / name
        if path.is_symlink():
            raise ValueError("Symlinked manifest")
        if path.exists():
            return path
    return root / names[-1]


def discover_dependencies(root: str = ".") -> List[Tuple[str, str, str]]:
    base = Path(root)
    deps = []
    py = _manifest(base, "Pipfile.lock", "requirements.txt")
    npm = _manifest(base, "package-lock.json", "package.json")
    if py.name == "Pipfile.lock":
        data = json.loads(py.read_text(encoding="utf8"))
        for section in ("default", "develop"):
            for name, item in data.get(section, {}).items():
                version = item.get("version", "")
                if version.startswith("=="):
                    deps.append(("PyPI", name, version[2:]))
    elif py.exists():
        deps.extend(("PyPI", name, version) for name, version in _parse_requirements_txt(py))
    if npm.exists():
        data = json.loads(npm.read_text(encoding="utf8"))
        if npm.name == "package-lock.json":
            for path, item in data["packages"].items():
                if "node_modules/" in path and "version" in item:
                    name = item.get("name") or path.rsplit("node_modules/", 1)[1]
                    deps.append(("npm", name, item["version"]))
        else:
            for section in ("dependencies", "devDependencies"):
                for name, version in data.get(section, {}).items():
                    if re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][\w.+-]+)?", version):
                        deps.append(("npm", name, version))
    return list(dict.fromkeys(deps))


def _query_osv(deps: List[Tuple[str, str, str]]) -> dict:
    queries = [
        {"package": {"name": name, "ecosystem": ecosystem}, "version": version}
        for ecosystem, name, version in deps
    ]
    response = requests.post(OSV_BATCH_URL, json={"queries": queries}, timeout=TIMEOUT_SECONDS)
    response.raise_for_status()
    return response.json()


def _fetch_vuln_summary(vuln_id: str) -> Optional[dict]:
    try:
        response = requests.get(OSV_VULN_URL.format(id=vuln_id), timeout=TIMEOUT_SECONDS)
        response.raise_for_status()
        return response.json()
    except requests.RequestException:
        return None


def _severity_from_osv(vuln: dict) -> Severity:
    scores = []
    for sev in vuln.get("severity", []):
        vector = sev.get("score", "")
        try:
            parser = CVSS4 if vector.startswith("CVSS:4") else CVSS3 if vector.startswith("CVSS:3") else CVSS2
            scores.append(float(parser(vector).scores()[0]))
        except (CVSSError, ValueError, IndexError):
            continue
    if not scores:
        return Severity.MEDIUM
    score = max(scores)
    if score >= 9:
        return Severity.CRITICAL
    if score >= 7:
        return Severity.HIGH
    return Severity.MEDIUM if score >= 4 else Severity.LOW


def scan_dependencies(root: str = ".", max_lookups: int = 15) -> List[Finding]:
    findings: List[Finding] = []
    deps = discover_dependencies(root)
    if not deps:
        raise ValueError("No supported pins")
    results = _query_osv(deps)
    if len(results["results"]) != len(deps):
        raise ValueError("Incomplete OSV results")
    manifests = {
        "PyPI": _manifest(Path(root), "Pipfile.lock", "requirements.txt").name,
        "npm": _manifest(Path(root), "package-lock.json", "package.json").name,
    }
    counter = 0
    lookups = 0
    for (ecosystem, name, version), result in zip(deps, results.get("results", [])):
        if result.get("next_page_token"):
            raise ValueError("Incomplete advisory list")
        vuln_ids = [v["id"] for v in result.get("vulns", [])]
        for vuln_id in vuln_ids:
            if lookups >= max_lookups:
                raise ValueError("Advisory detail limit exceeded")
            lookups += 1
            detail = _fetch_vuln_summary(vuln_id)
            if not detail:
                raise ValueError("Missing OSV details")
            counter += 1
            severity = _severity_from_osv(detail)
            summary = detail.get("summary") or "See advisory for details."
            findings.append(
                Finding(
                    id=f"dep-{counter}",
                    title=f"Known vulnerability in {name}@{version} ({vuln_id})",
                    category=Category.DEPENDENCY,
                    severity=severity,
                    confidence=95,
                    file=manifests[ecosystem],
                    line=None,
                    claim=f"{name}@{version} has a publicly disclosed vulnerability: {vuln_id}.",
                    evidence=[summary[:300], f"Source: https://osv.dev/vulnerability/{vuln_id}"],
                    source="osv",
                    remediation=f"Upgrade {name} to a patched version referenced in the {vuln_id} advisory.",
                )
            )
    return findings
