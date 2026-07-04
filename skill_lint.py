#!/usr/bin/env python3
"""skill-lint: a CI linter for AI agent skills.

Deterministic checks for the failure modes that actually burn agent programs:
leaked secrets, PII in skill bodies, undeclared connectors, external sends
with no human checkpoint, and status-language inflation.

It produces a report, not a verdict. A human merges. Zero dependencies.

Usage:
    python3 skill_lint.py <path> [<path> ...] [--json] [--fail-on error|warning]
"""

import argparse
import json
import re
import sys
from pathlib import Path

__version__ = "0.1.0"

SEVERITIES = {"error": 2, "warning": 1, "info": 0}


class Finding:
    def __init__(self, code, severity, path, line, message):
        self.code = code
        self.severity = severity
        self.path = str(path)
        self.line = line
        self.message = message

    def as_dict(self):
        return {
            "code": self.code,
            "severity": self.severity,
            "path": self.path,
            "line": self.line,
            "message": self.message,
        }

    def __repr__(self):
        loc = f"{self.path}:{self.line}" if self.line else self.path
        return f"{loc} [{self.severity.upper()} {self.code}] {self.message}"


# ---------------------------------------------------------------------------
# Frontmatter (minimal YAML subset: top-level scalars and flat lists)
# ---------------------------------------------------------------------------

def parse_frontmatter(text):
    """Return (dict, body_start_line). dict is None if no frontmatter block."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None, 1
    fm = {}
    key = None
    for i, raw in enumerate(lines[1:], start=2):
        line = raw.rstrip()
        if line.strip() == "---":
            return fm, i + 1
        if not line.strip() or line.strip().startswith("#"):
            continue
        m = re.match(r"^([A-Za-z0-9_-]+):\s*(.*)$", line)
        if m and not line.startswith((" ", "\t")):
            key, val = m.group(1), m.group(2).strip()
            if val.startswith("[") and val.endswith("]"):
                fm[key] = [v.strip().strip("'\"") for v in val[1:-1].split(",") if v.strip()]
            else:
                fm[key] = val.strip("'\"") if val else []
        elif key is not None and re.match(r"^\s+-\s+", line):
            item = re.sub(r"^\s+-\s+", "", line).strip().strip("'\"")
            if not isinstance(fm.get(key), list):
                fm[key] = []
            fm[key].append(item)
        # nested mappings and anything fancier are ignored on purpose
    return None, 1  # opened but never closed


# ---------------------------------------------------------------------------
# SL00x: secrets and PII
# ---------------------------------------------------------------------------

SECRET_PATTERNS = [
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "API secret key (sk-...)"),
    (re.compile(r"\bghp_[A-Za-z0-9]{36}\b"), "GitHub personal access token"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "Slack token"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private key block"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\."), "JWT"),
]
GENERIC_SECRET = re.compile(
    r"""(?i)\b(api[_-]?key|secret|token|password)\b\s*[:=]\s*['"][A-Za-z0-9+/_-]{16,}['"]"""
)
PII_PATTERNS = [
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "SSN-formatted number"),
    (re.compile(r"\b\d{2}-\d{7}\b"), "EIN-formatted number"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@(?!example\.(?:com|org|net))[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
     "email address"),
    (re.compile(r"(?<![\d.-])\+?1?[ .-]?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}\b"), "phone number"),
]


def check_secrets(path, text):
    findings = []
    for n, line in enumerate(text.splitlines(), 1):
        for pat, label in SECRET_PATTERNS:
            if pat.search(line):
                findings.append(Finding("SL001", "error", path, n,
                                        f"possible {label} in skill content"))
        if GENERIC_SECRET.search(line):
            findings.append(Finding("SL001", "error", path, n,
                                    "credential-shaped assignment (key/secret/token = literal)"))
        for pat, label in PII_PATTERNS:
            if pat.search(line):
                findings.append(Finding("SL002", "warning", path, n,
                                        f"{label} in skill content; skills should reference PII, never embed it"))
    return findings


# ---------------------------------------------------------------------------
# SL01x: frontmatter contract
# ---------------------------------------------------------------------------

def check_frontmatter(path, text):
    findings = []
    fm, _ = parse_frontmatter(text)
    if fm is None:
        findings.append(Finding("SL010", "error", path, 1,
                                "missing or unterminated frontmatter block (--- ... ---)"))
        return findings, {}
    name = fm.get("name")
    desc = fm.get("description")
    if not name or isinstance(name, list):
        findings.append(Finding("SL011", "error", path, 1, "frontmatter missing 'name'"))
    else:
        if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name):
            findings.append(Finding("SL012", "warning", path, 1,
                                    f"name '{name}' is not kebab-case"))
        parent = Path(path).parent.name
        if parent not in ("fixtures",) and name != parent:
            findings.append(Finding("SL013", "warning", path, 1,
                                    f"name '{name}' does not match directory '{parent}'"))
    if not desc or isinstance(desc, list):
        findings.append(Finding("SL011", "error", path, 1, "frontmatter missing 'description'"))
    else:
        if len(desc) < 20:
            findings.append(Finding("SL014", "warning", path, 1,
                                    "description under 20 chars; routers select on descriptions"))
        if len(desc) > 1024:
            findings.append(Finding("SL014", "warning", path, 1, "description over 1024 chars"))
    return findings, fm


# ---------------------------------------------------------------------------
# SL02x: connectors declared = connectors used
# ---------------------------------------------------------------------------

MCP_REF = re.compile(r"\bmcp__([A-Za-z0-9-]+)__[A-Za-z0-9_]+\b")


def check_connectors(path, text, fm):
    findings = []
    declared = set()
    for key in ("connectors", "tools", "allowed-tools"):
        v = fm.get(key)
        if isinstance(v, list):
            for item in v:
                m = MCP_REF.search(item)
                declared.add(m.group(1) if m else item.split("(")[0].strip().lower())
        elif isinstance(v, str) and v:
            declared.add(v.lower())
    used = set()
    for n, line in enumerate(text.splitlines(), 1):
        for m in MCP_REF.finditer(line):
            server = m.group(1)
            used.add(server)
            if declared and server not in {d.replace("mcp__", "") for d in declared} \
                    and server.lower() not in declared:
                findings.append(Finding("SL020", "warning", path, n,
                                        f"connector '{server}' used but not declared in frontmatter"))
    if not declared and used:
        findings.append(Finding("SL021", "warning", path, 1,
                                f"skill uses connectors ({', '.join(sorted(used))}) but declares none; "
                                "the connector credential is the real access boundary, declare it"))
    return findings


# ---------------------------------------------------------------------------
# SL03x: external send without a human checkpoint
# ---------------------------------------------------------------------------

OUTBOUND = re.compile(
    r"(?i)\b(send|sends|post|posts|publish|publishes|email|emails|submit|submits|"
    r"apply|applies|tweet|tweets|dm|message|messages)\b.{0,60}\b"
    r"(email|message|post|tweet|dm|application|reply|note|update|invoice|to the customer|"
    r"to the user|to the client|externally)\b")
HITL = re.compile(
    r"(?i)\b(review|reviewed|approve|approval|draft[s]?[ -]only|confirm|confirmation|"
    r"human[ -]in[ -]the[ -]loop|hitl|sign[ -]?off|never send|does not send|awaiting|"
    r"asks? (?:the )?(?:user|operator|human)|by hand)\b")
AUTO_SEND = re.compile(r"\b(automatically|autonomously|without (?:review|approval|asking))\b"
                       r".{0,40}\b(send|post|publish|email|submit|reply)\b|"
                       r"\b(send|post|publish|email|submit|reply)\b.{0,40}"
                       r"\b(automatically|autonomously|without (?:review|approval|asking))\b",
                       re.IGNORECASE)


def check_hitl(path, text):
    findings = []
    has_hitl = bool(HITL.search(text))
    for n, line in enumerate(text.splitlines(), 1):
        if AUTO_SEND.search(line):
            findings.append(Finding("SL030", "error", path, n,
                                    "explicit autonomous external send; hard-reject category"))
        elif OUTBOUND.search(line) and not has_hitl:
            findings.append(Finding("SL031", "warning", path, n,
                                    "outbound action with no human checkpoint anywhere in the skill; "
                                    "make review an architectural property, not a hope"))
    return findings


# ---------------------------------------------------------------------------
# SL04x: status-language inflation
# ---------------------------------------------------------------------------

STATUS_CLAIM = re.compile(r"(?i)\b(in production|production-ready|battle-tested|"
                          r"deployed (?:to|at|in)|shipped to production|live with customers)\b")
VERIFICATION = re.compile(r"(?i)\b(tests?|(?<!battle-)tested|eval suite|evals?|evaluation|"
                          r"ci\b|coverage|benchmark|monitored|telemetry|observability)\b")


def check_status_language(path, text):
    findings = []
    if not STATUS_CLAIM.search(text):
        return findings
    if VERIFICATION.search(text):
        return findings
    for n, line in enumerate(text.splitlines(), 1):
        if STATUS_CLAIM.search(line):
            findings.append(Finding("SL040", "warning", path, n,
                                    "production/deployment claim with no referenced verification "
                                    "(tests, evals, telemetry); drafted is not prototyped is not built"))
    return findings


# ---------------------------------------------------------------------------
# SL05x: near-duplicate skills across the catalog
# ---------------------------------------------------------------------------

def _shingles(s, k=3):
    words = re.findall(r"[a-z0-9]+", s.lower())
    return {" ".join(words[i:i + k]) for i in range(max(0, len(words) - k + 1))}


def check_duplicates(entries):
    findings = []
    seen = []
    for path, fm in entries:
        blob = f"{fm.get('name', '')} {fm.get('description', '')}"
        sh = _shingles(blob)
        if not sh:
            continue
        for other_path, other_sh in seen:
            inter = len(sh & other_sh)
            union = len(sh | other_sh)
            if union and inter / union > 0.6:
                findings.append(Finding("SL050", "warning", path, 1,
                                        f"near-duplicate of {other_path} "
                                        f"(jaccard {inter / union:.2f}); consolidate or differentiate"))
        seen.append((path, sh))
    return findings


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def discover(paths):
    files = []
    for p in paths:
        p = Path(p)
        if p.is_file() and p.name.upper() == "SKILL.MD":
            files.append(p)
        elif p.is_dir():
            files.extend(sorted(p.rglob("SKILL.md")))
    return files


def lint_file(path):
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    findings = []
    fm_findings, fm = check_frontmatter(path, text)
    findings += fm_findings
    findings += check_secrets(path, text)
    findings += check_connectors(path, text, fm)
    findings += check_hitl(path, text)
    findings += check_status_language(path, text)
    return findings, fm


def run(paths):
    files = discover(paths)
    all_findings = []
    entries = []
    for f in files:
        findings, fm = lint_file(f)
        all_findings += findings
        entries.append((str(f), fm))
    all_findings += check_duplicates(entries)
    return files, all_findings


def main(argv=None):
    ap = argparse.ArgumentParser(prog="skill-lint", description=__doc__)
    ap.add_argument("paths", nargs="+", help="skill files or directories to lint")
    ap.add_argument("--json", action="store_true", help="emit JSON")
    ap.add_argument("--fail-on", choices=["error", "warning"], default="error",
                    help="exit non-zero at or above this severity (default: error)")
    args = ap.parse_args(argv)

    files, findings = run(args.paths)
    errors = [f for f in findings if f.severity == "error"]
    warnings = [f for f in findings if f.severity == "warning"]

    if args.json:
        print(json.dumps({
            "version": __version__,
            "files_scanned": len(files),
            "findings": [f.as_dict() for f in findings],
            "summary": {"errors": len(errors), "warnings": len(warnings)},
        }, indent=2))
    else:
        if not files:
            print("skill-lint: no SKILL.md files found under the given paths")
        by_path = {}
        for f in findings:
            by_path.setdefault(f.path, []).append(f)
        for path in sorted(by_path):
            print(f"\n{path}")
            for f in sorted(by_path[path], key=lambda x: (x.line or 0)):
                print(f"  {f.line or '-'}: [{f.severity.upper()} {f.code}] {f.message}")
        print(f"\nskill-lint v{__version__}: {len(files)} file(s) scanned, "
              f"{len(errors)} error(s), {len(warnings)} warning(s).")
        print("This is a report, not a verdict. A human merges.")

    threshold = SEVERITIES[args.fail_on]
    worst = max((SEVERITIES[f.severity] for f in findings), default=0)
    return 1 if worst >= threshold and (errors or (warnings and threshold == 1)) else 0


if __name__ == "__main__":
    sys.exit(main())
