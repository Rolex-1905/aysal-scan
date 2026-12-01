"""`aysal-scan fix`: remove found secrets from the working tree and prepare the history clean-up.

Safety model
------------
* Dry run unless ``--apply`` is given.
* Git is the undo button: files with uncommitted changes (or untracked files) are refused unless
  ``--force``; the original is never copied elsewhere, because a backup would hold the secret.
* Raw secrets are never printed. A replacements file (needed by ``git filter-repo``) is the only place
  they are written, only when explicitly requested, never inside the repository, mode 0600.
* Editing files does NOT make a leaked credential safe. The output always lists the revoke steps first.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from aysal_scan.models import Finding, SecretType
from aysal_scan.remediation import remediation_for
from aysal_scan.scanner.file_scanner import _pem_block, _secret_id

DEFAULT_REPLACEMENT = "REDACTED_BY_AYSAL_SCAN"
PEM_PLACEHOLDER = "-----REDACTED PRIVATE KEY-----"
_PEM_HEADER = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----")
_PEM_INLINE = re.compile(r"-----BEGIN [^-]*PRIVATE KEY[^-]*-----.*?-----END [^-]*PRIVATE KEY[^-]*-----")
_DB_PASSWORD = re.compile(r"^([a-z0-9+]+://[^:@\s/]*:)([^@\s]+)(@.*)$", re.IGNORECASE)


@dataclass
class FilePlan:
    path: Path
    finding_id: str
    secret_type: SecretType
    masked: str
    occurrences: int


@dataclass
class FixPlan:
    edits: list[FilePlan] = field(default_factory=list)
    manual: list[tuple[Finding, str]] = field(default_factory=list)        # (finding, reason)
    needles: dict[str, list[str]] = field(default_factory=dict)            # finding id -> literal strings
    history_only: list[Finding] = field(default_factory=list)

    @property
    def files(self) -> list[Path]:
        return sorted({e.path for e in self.edits})


# ---------------------------------------------------------------- needles

def needles_for(finding: Finding, raw: str) -> tuple[list[str], Optional[str]]:
    """Literal strings to replace for a finding, or (``[]``, reason) when it cannot be done safely."""
    if "decoded-base64" in finding.tags:
        return [], "the secret is stored base64-encoded; edit it by hand"
    if finding.secret_type == SecretType.GCP_SERVICE_ACCOUNT:
        return [], "service-account key file: delete the key in Google Cloud and remove the file"
    if finding.secret_type == SecretType.PRIVATE_KEY:
        return [], None          # handled by block replacement
    if not raw or len(raw) < 8:
        return [], "no exact value available"
    if finding.secret_type in (SecretType.AWS_ACCESS_KEY, SecretType.TWILIO) and ":" in raw:
        return [p for p in raw.split(":", 1) if p], None
    return [raw], None


def _replace_needle(text: str, needle: str, finding: Finding, replacement: str) -> tuple[str, int]:
    count = text.count(needle)
    if not count:
        return text, 0
    if finding.secret_type == SecretType.DATABASE_URL:
        m = _DB_PASSWORD.match(needle)
        if m:  # keep user/host readable; redact only the password
            return text.replace(needle, m.group(1) + replacement + m.group(3)), count
    return text.replace(needle, replacement), count


def _redact_pem(text: str, finding_id: str) -> tuple[str, int]:
    """Replace every private-key block whose fingerprint equals ``finding_id``."""
    raw_lines = text.splitlines(keepends=True)
    lines = [ln.rstrip("\r\n") for ln in raw_lines]
    out: list[str] = []
    i, hits = 0, 0
    while i < len(lines):
        if _PEM_HEADER.search(lines[i]):
            block = _pem_block(lines, i)
            if block is not None and _secret_id(block[1]) == finding_id:
                end, _body = block
                hits += 1
                if end == i:   # single-line, JSON-escaped key: keep the rest of the line intact
                    out.append(_PEM_INLINE.sub(PEM_PLACEHOLDER, raw_lines[i]))
                else:
                    ending = raw_lines[end][len(lines[end]):]
                    out.append(PEM_PLACEHOLDER + ending)
                i = end + 1
                continue
        out.append(raw_lines[i])
        i += 1
    return "".join(out), hits


def _read(path: Path) -> str:
    return path.read_bytes().decode("utf-8", errors="surrogateescape")


def _paths_of(f: Finding) -> list[Path]:
    return list(dict.fromkeys([Path(f.file_path)] + [Path(loc.file_path) for loc in f.locations]))


# ---------------------------------------------------------------- planning

def build_plan(findings: list[Finding], raw_values: dict[str, str], replacement: str = DEFAULT_REPLACEMENT) -> FixPlan:
    plan = FixPlan()
    for f in findings:
        needles, reason = needles_for(f, raw_values.get(f.id, ""))
        if reason:
            plan.manual.append((f, reason))
            continue
        total = 0
        for path in _paths_of(f):
            if not path.is_file():
                continue
            text = _read(path)
            if f.secret_type == SecretType.PRIVATE_KEY:
                count = _redact_pem(text, f.id)[1]
            else:
                count = sum(_replace_needle(text, n, f, replacement)[1] for n in needles)
            if count:
                total += count
                plan.edits.append(FilePlan(path, f.id, f.secret_type, f.masked_value, count))
        plan.needles[f.id] = _pem_lines(f) if f.secret_type == SecretType.PRIVATE_KEY else needles
        if total == 0:
            plan.manual.append((f, "the value was not found in the working tree (already removed?)"))
    return plan


def _pem_lines(finding: Finding) -> list[str]:
    """Body lines of a private key, for the filter-repo replacements file."""
    for path in _paths_of(finding):
        if not path.is_file():
            continue
        lines = [ln.rstrip("\r\n") for ln in _read(path).splitlines(keepends=True)]
        for i, ln in enumerate(lines):
            if _PEM_HEADER.search(ln):
                block = _pem_block(lines, i)
                if block and block[0] > i and _secret_id(block[1]) == finding.id:
                    return [x for x in lines[i + 1:block[0]] if x.strip() and not x.startswith("-----")]
    return []


# ---------------------------------------------------------------- git safety

def git_state(path: Path) -> str:
    """'clean' | 'dirty' | 'untracked' | 'no-repo'."""
    try:
        top = subprocess.run(["git", "-C", str(path.parent), "rev-parse", "--show-toplevel"],
                             capture_output=True, text=True, timeout=30)
        if top.returncode != 0:
            return "no-repo"
        status = subprocess.run(["git", "-C", str(path.parent), "status", "--porcelain", "--", path.name],
                                capture_output=True, text=True, timeout=30).stdout
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return "no-repo"
    if status.startswith("??"):
        return "untracked"
    return "dirty" if status.strip() else "clean"


def unsafe_files(plan: FixPlan) -> list[tuple[Path, str]]:
    out = []
    for p in plan.files:
        state = git_state(p)
        if state != "clean":
            out.append((p, state))
    return out


# ---------------------------------------------------------------- applying

def _write_atomic(path: Path, text: str) -> None:
    data = text.encode("utf-8", errors="surrogateescape")
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".aysal-fix-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        shutil.copymode(path, tmp)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def apply_plan(findings: list[Finding], raw_values: dict[str, str], plan: FixPlan,
               replacement: str = DEFAULT_REPLACEMENT) -> list[Path]:
    """Rewrite every planned file once. Returns the files that changed."""
    by_file: dict[Path, list[Finding]] = {}
    wanted = {e.finding_id for e in plan.edits}
    for f in findings:
        if f.id in wanted:
            for path in _paths_of(f):
                by_file.setdefault(path, []).append(f)
    changed: list[Path] = []
    for path, fs in by_file.items():
        if not path.is_file():
            continue
        text = original = _read(path)
        for f in fs:
            if f.secret_type == SecretType.PRIVATE_KEY:
                text, _ = _redact_pem(text, f.id)
            else:
                for needle in needles_for(f, raw_values.get(f.id, ""))[0]:
                    text, _ = _replace_needle(text, needle, f, replacement)
        if text != original:
            _write_atomic(path, text)
            changed.append(path)
    return changed


# ---------------------------------------------------------------- history clean-up

def write_replacements(path: Path, plan: FixPlan, replacement: str = DEFAULT_REPLACEMENT) -> int:
    """Write a git-filter-repo ``--replace-text`` file. CONTAINS SECRETS; mode 0600 where supported."""
    lines = [f"literal:{n}==>{replacement}" for needles in plan.needles.values() for n in needles
             if n and "\n" not in n]
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + ("\n" if lines else ""))
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return len(lines)


def is_inside(path: Path, root: Path) -> bool:
    try:
        Path(path).resolve().relative_to(Path(root).resolve())
        return True
    except ValueError:
        return False


def next_steps(findings: list[Finding], replacements_file: Optional[str]) -> list[str]:
    """Plain-language steps. Revoking comes first: a secret that was ever public is compromised."""
    steps = ["1. REVOKE every credential below FIRST. Anything that was ever pushed must be treated as stolen:"]
    seen: set[SecretType] = set()
    for f in findings:
        if f.secret_type in seen:
            continue
        seen.add(f.secret_type)
        first = remediation_for(f.secret_type).splitlines()[0].replace("1. ", "", 1)
        steps.append(f"     - {f.secret_type.value}: {first}")
    rep = replacements_file or "<replacements-file>"
    steps += [
        "2. Remove the values from git history (rewrites every commit, so coordinate with your team):",
        "     pip install git-filter-repo",
        f"     git filter-repo --replace-text {rep}",
        "     git push --force --all && git push --force --tags",
        "   (Re-run with --write-replacements <file outside the repo> to create that file; it contains the "
        "secrets, so delete it afterwards.)",
        "3. Ask collaborators to re-clone, and review access logs for use of these credentials.",
    ]
    return steps
