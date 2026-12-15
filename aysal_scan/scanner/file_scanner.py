"""File / directory / text scanning.

Key behaviours
--------------
* ``scan_content`` is the single detection entry point used by every scan mode.
* Directory walking prunes skipped directories instead of enumerating them
  (a 60,000-file ``node_modules`` costs ~0 instead of seconds), never follows
  symlinks, skips binaries and oversized files, and reports what it skipped.
* ``AysalScanignore`` uses real gitignore semantics (via ``pathspec``).
* Raw secret values are returned separately (``raw_values``) and never stored
  on ``Finding`` objects.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import multiprocessing
import os
import re
import threading
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Any

import pathspec

from aysal_scan.models import Finding, SecretType, Severity
from aysal_scan.scanner.entropy import is_high_entropy_secret, shannon_entropy
from aysal_scan.scanner.offline import aws_account_id
from aysal_scan.scanner.archives import (
    ArchiveLimits, is_archive_name, is_image_tar, iter_archive, iter_image,
)
from aysal_scan.scanner.patterns import (
    get_all_patterns,
    get_custom_patterns,
    register_custom_patterns,
    is_placeholder_value,
    looks_like_code_reference,
)

IGNORE_FILE_NAME = "AysalScanignore"
DEFAULT_MAX_FILE_SIZE = 5 * 1024 * 1024  # 5 MB
PARALLEL_THRESHOLD = 300                 # use worker processes only for at least this many files
MAX_AUTO_WORKERS = 8

# ---------------------------------------------------------------------------
# What we skip by default
# ---------------------------------------------------------------------------

SKIP_EXTENSIONS: frozenset[str] = frozenset({
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".ico", ".webp", ".svg", ".tiff",
    ".pdf", ".zip", ".gz", ".tar", ".tgz", ".bz2", ".xz", ".7z", ".rar",
    ".mp3", ".mp4", ".avi", ".mov", ".wav", ".flac", ".ogg", ".webm",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".class", ".pyc", ".pyo", ".whl",
    ".lock", ".map", ".sqlite", ".db", ".pfx", ".p12", ".jks",
})

# Lock files are skipped by *file name* (checked separately from directories).
SKIP_FILE_NAMES: frozenset[str] = frozenset({
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "composer.lock", "Gemfile.lock", "poetry.lock", "Pipfile.lock", "Cargo.lock",
    "go.sum", "bun.lockb", "gradle.lockfile",
})

# Directory *names* skipped wherever they appear. Deliberately excludes names
# that commonly hold real secrets (logs, bin, env, tmp, out, output, site).
SKIP_DIR_NAMES: frozenset[str] = frozenset({
    ".git", ".hg", ".svn", "node_modules", "bower_components", "__pycache__",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox", ".nox", ".eggs",
    ".venv", "venv", "virtualenv", "site-packages", ".cache",
    ".idea", ".vscode", ".terraform", ".gradle", ".parcel-cache",
    ".turbo", ".angular", ".dart_tool",
})

# Directories that hold generated or third-party code but that real secrets DO end up in (a
# committed ``dist/.env``, a ``vendor/config.php``). They are scanned, and every finding inside
# is lowered one severity level and tagged ``build-artifact``, because such files are far more
# often copies or samples than the project's own live configuration.
GENERATED_DIR_NAMES: frozenset[str] = frozenset({
    "dist", "build", "vendor", "coverage", "htmlcov", ".next", ".nuxt", "Pods",
})

# Multi-segment directory paths, matched as contiguous path *components*.
SKIP_DIR_SEQUENCES: tuple[tuple[str, ...], ...] = (
    ("tests", "fixtures"), ("public", "build"), ("docs", "_build"),
)

_MINIFIED_MARKERS = (".min.", ".chunk.", ".bundle.")


# ---------------------------------------------------------------------------
# Ignore file handling (gitignore semantics via pathspec)
# ---------------------------------------------------------------------------

_tls = threading.local()
_ignore_options: dict[str, Any] = {"explicit": None, "disabled": False}


def configure_ignore(explicit: Optional[Path] = None, disabled: bool = False) -> None:
    """Choose which ignore file is honoured.

    explicit: use this file instead of discovering AysalScanignore in the scanned tree.
    disabled: ignore every AysalScanignore. Use this for UNTRUSTED repositories: a
              hostile repo can ship an AysalScanignore containing ``*`` to hide secrets.
    """
    _ignore_options["explicit"] = Path(explicit) if explicit else None
    _ignore_options["disabled"] = disabled


def _compile_spec(lines: list[str]):
    spec_cls = getattr(pathspec, "GitIgnoreSpec", None)
    if spec_cls is not None:
        return spec_cls.from_lines(lines)
    return pathspec.PathSpec.from_lines("gitwildmatch", lines)


def _build_spec(lines: list[str]):
    """Compile ignore patterns. An invalid pattern is skipped (and counted), never fatal: a hostile
    repository must not be able to crash the scan with a malformed ignore file."""
    try:
        return _compile_spec(lines)
    except Exception:  # noqa: BLE001 - pathspec raises several error types for bad patterns
        good = []
        for line in lines:
            try:
                _compile_spec([line])
                good.append(line)
            except Exception:  # noqa: BLE001
                _tls.bad_patterns = getattr(_tls, "bad_patterns", 0) + 1
        return _compile_spec(good)


def _find_ignore_file(root: Path) -> Optional[Path]:
    start = root if root.is_dir() else root.parent
    for candidate_dir in [start, *start.parents]:
        candidate = candidate_dir / IGNORE_FILE_NAME
        if candidate.is_file():
            return candidate
        if (candidate_dir / ".git").exists():
            break  # repo boundary: do not look above the repository root
    return None


def load_ignore_patterns_for_root(root: Path) -> None:
    """Load ignore rules for ``root`` into thread-local state (replaces any previous state)."""
    _tls.spec = None
    _tls.prefix = ""
    _tls.ignore_path = None
    _tls.ignored = 0
    _tls.hides = ()
    _tls.bad_patterns = 0
    if _ignore_options["disabled"]:
        return
    root = Path(root).resolve()
    ignore_path = _ignore_options["explicit"] or _find_ignore_file(root)
    if ignore_path is None:
        return
    try:
        lines = ignore_path.read_text(encoding="utf-8-sig").splitlines()
    except (OSError, UnicodeDecodeError):
        return
    _tls.spec = _build_spec(lines)
    _tls.ignore_path = ignore_path
    base = ignore_path.resolve().parent
    try:
        rel = root.relative_to(base)
        _tls.prefix = "" if str(rel) == "." else rel.as_posix().rstrip("/") + "/"
    except ValueError:
        _tls.prefix = ""
    _tls.hides = tuple(p for p in _SECRET_FILE_PROBES + _SOURCE_FILE_PROBES
                       if _tls.spec.match_file(_tls.prefix + p))


def _ignored_by_spec(rel_posix: str, is_dir: bool = False) -> bool:
    spec = getattr(_tls, "spec", None)
    if spec is None:
        return False
    path = getattr(_tls, "prefix", "") + rel_posix
    hit = bool(spec.match_file(path + ("/" if is_dir else "")))
    if hit:
        _tls.ignored = getattr(_tls, "ignored", 0) + 1
    return hit


# Names a sane ignore file never hides. If it does, the result of the scan cannot be trusted.
_SECRET_FILE_PROBES = (".env", "config/.env.production", "credentials.json", "id_rsa", "config/secrets.yml")
_SOURCE_FILE_PROBES = ("src/app.py", "main.py", "index.js")


def ignore_warnings() -> list[str]:
    """Warnings about the ignore file used by the most recent scan on this thread.

    A repository you do not control can ship an ``AysalScanignore`` that hides its own secrets
    (``*`` hides everything). Hidden paths are therefore always counted and reported, and a file
    that hides names which normally hold secrets gets an explicit warning.
    """
    path = getattr(_tls, "ignore_path", None)
    if path is None:
        return []
    out = []
    n = getattr(_tls, "ignored", 0)
    if n:
        out.append(f"{n} path(s) were skipped because of the ignore file {path}")
    bad = getattr(_tls, "bad_patterns", 0)
    if bad:
        out.append(f"{bad} invalid pattern(s) in the ignore file {path} were skipped")
    hides = getattr(_tls, "hides", ())
    if hides:
        out.append(
            f"WARNING: the ignore file {path} hides files that normally hold secrets or code "
            f"({', '.join(hides)}). A clean result is not trustworthy for a repository you do not "
            "control: re-run with --no-ignore-file."
        )
    return out


# ---------------------------------------------------------------------------
# Skip decisions
# ---------------------------------------------------------------------------

def _has_sequence(parts: tuple[str, ...], seq: tuple[str, ...]) -> bool:
    n = len(seq)
    return any(parts[i:i + n] == seq for i in range(len(parts) - n + 1))


def _dir_name_skipped(name: str) -> bool:
    return name in SKIP_DIR_NAMES or name.endswith(".egg-info")


def _safe_is_file(path: Path) -> bool:
    """``Path.is_file`` raises PermissionError on directories we may list but not inspect."""
    try:
        return path.is_file()
    except OSError:
        return False


def _should_skip_dir(rel_dir: Path, abs_dir: Optional[Path] = None) -> bool:
    """Used by the directory walker to prune whole subtrees."""
    if _dir_name_skipped(rel_dir.name):
        return True
    if any(_has_sequence(rel_dir.parts, seq) for seq in SKIP_DIR_SEQUENCES):
        return True
    if abs_dir is not None and _safe_is_file(abs_dir / "pyvenv.cfg"):
        return True  # any virtualenv, whatever it is called
    return _ignored_by_spec(rel_dir.as_posix(), is_dir=True)


def _should_skip(path: Path) -> bool:
    """Decide whether a repo-/root-relative *file* path is skipped."""
    parts = path.parts
    dir_parts = parts[:-1]
    name = path.name

    if any(_dir_name_skipped(p) for p in dir_parts):
        return True
    if any(_has_sequence(dir_parts, seq) for seq in SKIP_DIR_SEQUENCES):
        return True
    if name in SKIP_FILE_NAMES:
        return True
    if path.suffix.lower() in SKIP_EXTENSIONS:
        return True
    lowered = name.lower()
    if lowered.endswith((".min.js", ".min.css", ".d.ts")):
        return True
    if lowered.endswith((".js", ".css")) and any(m in lowered for m in _MINIFIED_MARKERS):
        return True
    return _ignored_by_spec(path.as_posix())


# ---------------------------------------------------------------------------
# Value helpers
# ---------------------------------------------------------------------------

_ID_SALT = os.environ.get("AYSAL_SCAN_ID_SALT")


def _secret_id(value: str) -> str:
    """Stable finding id. Plain SHA-256 by default (compatible with v1 baselines);
    HMAC-SHA256 when AYSAL_SCAN_ID_SALT is set so ids in shared reports cannot be
    brute-forced offline for weak secrets."""
    data = value.encode("utf-8", errors="ignore")
    if _ID_SALT:
        return hmac.new(_ID_SALT.encode(), data, hashlib.sha256).hexdigest()
    return hashlib.sha256(data).hexdigest()


def _mask(value: str) -> str:
    """Reveal at most ~25% of a value (8 chars of a long token, 4 of a short one)."""
    n = len(value)
    if n <= 8:
        return "****"
    if n <= 16:
        return value[:2] + "*" * (n - 4) + value[-2:]
    return value[:4] + "*" * (n - 8) + value[-4:]


_EXAMPLE_MARKERS = (".example", ".sample", ".template", ".dist", "-example", "_example",
                    ".tmpl", ".tpl", ".default")


def _context_adjust(
    file_path: str, severity: Severity, rel_path: Optional[str] = None
) -> tuple[Severity, list[str]]:
    """Example/template files and generated/vendored folders are classic sources of false
    alarms: lower severity one level for each.

    ``rel_path`` is the path relative to the scan root; it is used for the folder test so that
    a parent folder of the scan root (``/home/me/build/project``) never counts.
    """
    tags: list[str] = []
    name = Path(file_path).name.lower()
    if name.startswith(("example", "sample")) or any(m in name for m in _EXAMPLE_MARKERS):
        severity = severity.lowered()
        tags.append("example-file")
    folders = Path(rel_path if rel_path is not None else file_path).parts[:-1]
    if any(part in GENERATED_DIR_NAMES for part in folders):
        severity = severity.lowered()
        tags.append("build-artifact")
    return severity, tags


# ---------------------------------------------------------------------------
# Companion-secret pairing
# ---------------------------------------------------------------------------

_AWS_SECRET_KEY_RE = re.compile(
    r'(?:AWS_SECRET_ACCESS_KEY|aws_secret_access_key)\s*[:=]\s*["\']?'
    r'([A-Za-z0-9/+=]{40})["\']?'
)
_TWILIO_AUTH_TOKEN_RE = re.compile(
    r'(?:TWILIO_AUTH_TOKEN|auth_token|authToken)\s*[:=]\s*["\']?'
    r'([a-fA-F0-9]{32})["\']?'
)
# Rules are skipped for a file that does not contain their literal keyword (see derive_keywords).
# Switched off only by tests that prove the filter never changes a result.
_PREFILTER = {"enabled": True}

_CODE_EXTENSIONS = frozenset({
    ".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".java", ".kt", ".scala", ".go",
    ".rs", ".cs", ".swift", ".c", ".h", ".cpp", ".hpp", ".rb",
})
_IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _is_code_reference_assignment(
    file_path: str, line_before_key: str, before_value: str, value: str
) -> bool:
    """An assignment whose right-hand side is a bare identifier, call or type name in a source file.

    In code a literal secret is a quoted string; an unquoted identifier is a variable, a function
    name or a type annotation. Only applied to source-code file types (in ``.env`` or YAML an
    unquoted word IS the value) and only when the assignment is not inside a string: a token in a
    URL query inside a string literal is still reported.
    """
    if Path(file_path).suffix.lower() not in _CODE_EXTENSIONS:
        return False
    if any(q in line_before_key for q in "'\"`") or line_before_key.endswith(("?", "&")):
        return False
    if before_value.rstrip().endswith(("'", '"', "`")):
        return False
    return bool(_IDENTIFIER_RE.fullmatch(value))


_AWS_SECRET_SHAPE_RE = re.compile(r"(?<![A-Za-z0-9/+_-])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=_-])")
_PAIR_DISTANCE = 2   # lines above/below an access key id searched for its secret


def _nearby_aws_secret(lines: list[str], idx: int) -> Optional[str]:
    """Find an AWS secret access key near the key id on line ``idx`` WITHOUT relying on a name.

    A secret access key is 40 characters of random base64 text. To avoid pairing the key id with an
    unrelated value (the pair is sent to AWS for verification) a candidate must be within
    ``_PAIR_DISTANCE`` lines, mix upper case, lower case and digits, have high entropy, and not be
    a hex digest such as a git commit id. The closest candidate wins.
    """
    for dist in range(_PAIR_DISTANCE + 1):
        for j in dict.fromkeys((idx + dist, idx - dist)):
            if not 0 <= j < len(lines):
                continue
            for m in _AWS_SECRET_SHAPE_RE.finditer(lines[j]):
                tok = m.group()
                if re.fullmatch(r"[0-9a-fA-F]{40}", tok):
                    continue
                if not (any(c.isdigit() for c in tok) and any(c.islower() for c in tok)
                        and any(c.isupper() for c in tok)):
                    continue
                if shannon_entropy(tok) < 4.0 or is_placeholder_value(tok):
                    continue
                return tok
    return None


# A line carrying one of these markers is never reported (inline suppression). The Gitleaks and
# detect-secrets markers are honoured too so existing code bases migrate without edits.
ALLOW_MARKERS: tuple[str, ...] = (
    "aysal-scan:allow", "aysalscan:allow", "gitleaks:allow",
    "pragma: allowlist secret", "pragma: allowlist-secret",
)


def _line_allowed(line: str) -> bool:
    low = line.lower()
    return any(marker in low for marker in ALLOW_MARKERS)


_ENTROPY_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_\-]{20,}")
_B64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=_-])")
_MAX_DECODE_TOKENS = 500       # per scan_content call
_MAX_DECODE_LINE = 20_000      # characters


def _try_b64_text(token: str) -> Optional[str]:
    """Decode a base64 token; return the text only if it is printable UTF-8 (not binary)."""
    try:
        raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw) < 8:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(ch.isprintable() or ch in "\n\r\t" for ch in text)
    return text if printable / len(text) >= 0.95 else None
_NAME_PREFIX_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,40}=(.+)$")
_BASE64_BODY_RE = re.compile(r"[A-Za-z0-9+/=]{32,}")


_BASE64_LINE_RE = re.compile(r"[A-Za-z0-9+/=]+")
_PGP_ARMOR_HEADER_RE = re.compile(r"[A-Za-z-]+: .*")


def _pem_block(lines: list[str], start: int) -> Optional[tuple[int, str]]:
    """Return (end_line_index, normalized_body) for a private-key block starting at ``start``.

    Returns None when there is no real key material (e.g. code or docs that merely mention the
    header). The body must be *consecutive base64-looking lines* directly after the header; the
    first line of ordinary text ends it, so surrounding source code is never mistaken for a key.
    Single-line, JSON-escaped (``\\n``) keys are handled separately.
    """
    header_line = lines[start]
    m = re.search(r"-----BEGIN [^-]*-----(.*)$", header_line)
    tail = m.group(1) if m else ""

    # Single-line form: "-----BEGIN PRIVATE KEY-----\\nMIIE...\\n-----END PRIVATE KEY-----\\n"
    if "\\n" in tail or "-----END" in tail:
        body = re.sub(r"-----END[^-]*-----.*$", "", tail)
        body = body.replace("\\n", "").replace("\\r", "")
        body = re.sub(r"\s+", "", body)
        if _BASE64_LINE_RE.fullmatch(body) and len(body) >= 32:
            return start, body

    parts: list[str] = []
    end = start
    longest = 0
    for j in range(start + 1, min(len(lines), start + 400)):
        line = lines[j].strip()
        if line.startswith("-----END"):
            end = j
            break
        if line == "" or _PGP_ARMOR_HEADER_RE.fullmatch(line):
            end = j
            continue
        if _BASE64_LINE_RE.fullmatch(line):
            parts.append(line)
            longest = max(longest, len(line))
            end = j
            continue
        break  # ordinary text: the key body (if any) has ended

    body = "".join(parts)
    if len(body) < 32 or longest < 20:
        return None
    return end, body


# ---------------------------------------------------------------------------
# Public material: certificates, public keys and checksums are not secrets
# ---------------------------------------------------------------------------
# Only the *entropy fallback* is switched off for these. Every named rule (AWS keys, tokens,
# private keys, ...) still runs on the same lines, so hiding a credential inside a fake
# "certificate" does not make it invisible.

_PUBLIC_PEM_BEGIN_RE = re.compile(
    r"^\s*-----BEGIN ((?:TRUSTED |X509 |NEW )?(?:CERTIFICATE(?: REQUEST)?|CRL)"
    r"|(?:RSA )?PUBLIC KEY)-----\s*$"
)
_PUBLIC_PEM_MAX_LINES = 400
_CHECKSUM_TOKEN_RE = re.compile(r"(?:sha(?:1|224|256|384|512)|md5)-[A-Za-z0-9+/]+={0,2}")   # SRI / lockfiles
_APK_SUM = r"Q(?:1[A-Za-z0-9+/]{27}|2[A-Za-z0-9+/]{43})="                               # apk SHA-1 / SHA-256 digest
# Whole-line formats that are nothing but a name and a digest. A line must match in full, so a
# credential appended to such a line is not hidden by it.
_CHECKSUM_LINE_RES = (
    re.compile(rf"[CZ]:{_APK_SUM}"),                                                  # apk db: package (C:) and file (Z:) digests
    re.compile(r"\S+\s+v\S+\s+h1:[A-Za-z0-9+/]{43}="),                                # go.sum / go.work.sum
    re.compile(r"[^,\s]+,sha256=[A-Za-z0-9_-]{43},\d*"),                               # Python wheel *.dist-info/RECORD
)
_APK_TRIGGERS_RE = re.compile(rf"{_APK_SUM}(?:\s+\S+)+")                              # apk db "triggers": digest + paths
_SSH_PUBKEY_RE = re.compile(
    r"(?:^|[\s,])(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com)"
    r"\s+(AAAA[A-Za-z0-9+/]{20,}={0,3})"
)


def _looks_like_der(body: str) -> bool:
    """True when base64 ``body`` starts like a DER structure (SEQUENCE, 0x30): real certificates
    and public keys do, so a block that only *claims* to be a certificate does not qualify."""
    if len(body) < 32:
        return False
    try:
        return base64.b64decode(body[:8], validate=True)[0] == 0x30
    except (binascii.Error, ValueError, IndexError):
        return False


def _public_pem_lines(lines: list[str]) -> set[int]:
    """Indexes of lines inside well-formed public PEM blocks (certificate, public key, CRL).

    Fail-safe: a block with no END marker, a body line that is not base64, or a body that is not
    DER-shaped is NOT suppressed, and private-key headers never match.
    """
    inside: set[int] = set()
    n = len(lines)
    i = 0
    while i < n:
        m = _PUBLIC_PEM_BEGIN_RE.match(lines[i])
        if not m:
            i += 1
            continue
        end_marker = f"-----END {m.group(1)}-----"
        body: list[str] = []
        j = i + 1
        closed = False
        while j < n and j <= i + _PUBLIC_PEM_MAX_LINES:
            text = lines[j].strip()
            if text == end_marker:
                closed = True
                break
            if text and not _BASE64_LINE_RE.fullmatch(text):
                break
            if text:
                body.append(text)
            j += 1
        if closed and _looks_like_der("".join(body)):
            inside.update(range(i, j + 1))
            i = j + 1
        else:
            i += 1
    return inside


def _is_checksum_token(token: str) -> bool:
    return bool(_CHECKSUM_TOKEN_RE.fullmatch(token))


def _is_checksum_line(line: str, norm_path: str) -> bool:
    """True for a line that is only a package or file digest in a known lock/db format."""
    text = line.strip()
    if not text or len(text) > 400:
        return False
    if any(r.fullmatch(text) for r in _CHECKSUM_LINE_RES):
        return True
    return "apk/db/" in norm_path and bool(_APK_TRIGGERS_RE.fullmatch(text))


def _extract_gcp_json(content: str, match_start: int) -> Optional[tuple[dict, int, int]]:
    """Find the JSON object containing a service-account marker. Returns (obj, start, end offsets)."""
    decoder = json.JSONDecoder()
    candidates = [m.start() for m in re.finditer(r"\{", content[:match_start + 1])][-25:]
    for idx in reversed(candidates):
        try:
            obj, end = decoder.raw_decode(content, idx)
        except ValueError:
            continue
        if isinstance(obj, dict) and obj.get("type") == "service_account" and end >= match_start:
            return obj, idx, end
    return None


# ---------------------------------------------------------------------------
# Core detection
# ---------------------------------------------------------------------------

def scan_content(
    content: str,
    file_path: str,
    line_map: Optional[list[int]] = None,
    commit_hash: Optional[str] = None,
    commit_date: Optional[str] = None,
    _depth: int = 0,
    _entropy: bool = True,
    rel_path: Optional[str] = None,
) -> tuple[list[Finding], dict[str, str]]:
    """Scan text and return ``(findings, raw_values)``.

    ``raw_values`` maps finding id -> raw secret (kept out of ``Finding`` on purpose).
    ``line_map`` optionally maps line index -> real file line number (used when scanning
    only the added lines of a git diff, whose positions differ from the file's).
    ``commit_hash`` / ``commit_date`` are copied onto every finding (history scans).
    """
    findings: list[Finding] = []
    raw_values: dict[str, str] = {}
    seen_ids: set[str] = set()

    lines = [ln.rstrip("\r") for ln in content.split("\n")]
    suppressed: set[int] = set()           # line indices consumed by a PEM block / GCP JSON
    public_lines = _public_pem_lines(lines) if "-----BEGIN" in content else set()   # certs / public keys
    norm_path = file_path.replace("\\", "/")
    paired_secrets: set[str] = set()       # secret halves already attached to an AWS key / Twilio SID
    line_spans: dict[int, list[tuple[int, int]]] = {}  # spans claimed by named rules, per line
    patterns = get_all_patterns()
    if _PREFILTER["enabled"]:
        lowered = content.lower()
        patterns = [p for p in patterns if not p.keywords or any(k in lowered for k in p.keywords)]

    def real_line(idx: int) -> int:
        if line_map is not None and idx < len(line_map):
            return line_map[idx]
        return idx + 1

    line_state = {"allowed": False}

    def add(finding: Finding, raw: str) -> None:
        if line_state["allowed"]:
            return  # inline suppression marker on this line
        findings.append(finding)
        raw_values[finding.id] = raw
        seen_ids.add(finding.id)

    # Character offset of the start of every line (for JSON extraction)
    offsets = [0]
    for ln in lines:
        offsets.append(offsets[-1] + len(ln) + 1)

    for idx, line in enumerate(lines):
        matched_spans: list[tuple[int, int]] = []
        line_state["allowed"] = _line_allowed(line)

        for pat in patterns:
            for match in pat.pattern.finditer(line):
                matched_spans.append(match.span())
                value = match.group(pat.value_group)
                severity = pat.default_severity
                tags: list[str] = []

                if pat.check_dummy and _B64_TOKEN_RE.fullmatch(value) and _try_b64_text(value) is not None:
                    # An encoded value (e.g. a Kubernetes `password: <base64>`): judge the DECODED
                    # text in the decode pass instead of flagging the base64 string itself.
                    matched_spans.pop()
                    continue

                if idx in suppressed and pat.secret_type in (
                    SecretType.PRIVATE_KEY, SecretType.GCP_SERVICE_ACCOUNT
                ):
                    continue

                if pat.requires_context and not any(
                    kw.lower() in line.lower() for kw in pat.context_keywords
                ):
                    continue

                if pat.check_dummy and (
                    is_placeholder_value(value) or looks_like_code_reference(value)
                    or _is_code_reference_assignment(
                        file_path, line[:match.start()],
                        line[match.start():match.start(pat.value_group)], value)
                ):
                    continue
                if pat.min_entropy and shannon_entropy(value) < pat.min_entropy:
                    continue
                if pat.validator is not None and not pat.validator(value):
                    continue
                if pat.adjust_severity is not None:
                    severity = pat.adjust_severity(value, severity)

                masked = None
                raw = value

                # ---- private keys: fingerprint the whole block, not the header ----
                if pat.secret_type == SecretType.PRIVATE_KEY:
                    block = _pem_block(lines, idx)
                    if block is None:
                        continue  # header mentioned in code/docs, no key material
                    end_idx, body = block
                    suppressed.update(range(idx, end_idx + 1))
                    raw = body
                    n_lines = end_idx - idx + 1
                    masked = f"{value} [{n_lines} line{'s' if n_lines != 1 else ''}]"

                # ---- GCP service account: parse the JSON object ----
                elif pat.secret_type == SecretType.GCP_SERVICE_ACCOUNT:
                    parsed = _extract_gcp_json(content, offsets[idx] + match.start())
                    if parsed is None:
                        continue  # fragment without a complete JSON object
                    obj, j_start, j_end = parsed
                    private_key = str(obj.get("private_key", ""))
                    gcp_tags: list[str] = []
                    if "PRIVATE KEY" not in private_key:
                        # A service-account identity without key material is not a credential.
                        severity = Severity.INFO
                        gcp_tags = ["no-private-key"]
                    first = content.count("\n", 0, j_start)
                    last = content.count("\n", 0, j_end)
                    suppressed.update(range(first, last + 1))
                    identity = f"{obj.get('client_email', '')}|{obj.get('private_key_id', '')}"
                    raw = json.dumps({
                        "project_id": obj.get("project_id", ""),
                        "client_email": obj.get("client_email", ""),
                        "private_key_id": obj.get("private_key_id", ""),
                    })
                    secret_id = _secret_id("gcp-sa:" + (identity if identity != "|" else private_key))
                    if secret_id in seen_ids:
                        continue
                    key_id = str(obj.get("private_key_id", "")) or "unknown"
                    add(
                        Finding(
                            id=secret_id, secret_type=pat.secret_type, severity=severity,
                            file_path=file_path, line_number=real_line(idx),
                            masked_value=f"service account key id {_mask(key_id)}",
                            rule_id=pat.rule_id, tags=gcp_tags,
                            commit_hash=commit_hash, commit_date=commit_date,
                        ),
                        raw,
                    )
                    continue

                secret_id = _secret_id(raw)
                if secret_id in seen_ids:
                    continue

                severity, ctx_tags = _context_adjust(file_path, severity, rel_path)
                tags.extend(ctx_tags)

                # ---- AWS: pair key id with a nearby secret access key ----
                if pat.secret_type == SecretType.AWS_ACCESS_KEY and value.startswith("AKIA"):
                    window = lines[max(0, idx - 5): idx + 6]
                    m = _AWS_SECRET_KEY_RE.search("\n".join(window))
                    if m:
                        raw = f"{value}:{m.group(1)}"
                        paired_secrets.add(m.group(1))
                    else:
                        near = _nearby_aws_secret(lines, idx)
                        if near:
                            raw = f"{value}:{near}"
                            paired_secrets.add(near)
                            tags.append("paired-by-proximity")
                elif pat.secret_type == SecretType.TWILIO:
                    window = lines[max(0, idx - 5): idx + 6]
                    m = _TWILIO_AUTH_TOKEN_RE.search("\n".join(window))
                    if m:
                        raw = f"{value}:{m.group(1)}"
                        paired_secrets.add(m.group(1))

                if pat.secret_type == SecretType.AWS_ACCESS_KEY:
                    account = aws_account_id(value)
                    if account:
                        tags.append(f"aws-account:{account}")

                add(
                    Finding(
                        id=secret_id, secret_type=pat.secret_type, severity=severity,
                        file_path=file_path, line_number=real_line(idx),
                        masked_value=masked or _mask(value), rule_id=pat.rule_id, tags=tags,
                        commit_hash=commit_hash, commit_date=commit_date,
                    ),
                    raw,
                )

        line_spans[idx] = matched_spans

        # ---- Entropy fallback for secrets no named rule recognised ----
        if idx in suppressed or idx in public_lines or not _entropy:
            continue
        if _is_checksum_line(line, norm_path):
            continue                        # apk db / go.sum / wheel RECORD digest lines
        pub_spans = [m.span(1) for m in _SSH_PUBKEY_RE.finditer(line)] if "AAAA" in line else []
        for tok in _ENTROPY_TOKEN_RE.finditer(line):
            if any(tok.start() < e and tok.end() > s for s, e in matched_spans):
                continue
            token = tok.group()
            prefixed = _NAME_PREFIX_RE.match(token)
            if prefixed and len(prefixed.group(1)) >= 20:
                token = prefixed.group(1)   # hash the value, not "NAME=value"
            if token.count("/") >= 4 or token.startswith("/"):
                continue                    # file path / URL fragment
            if not any(ch.isdigit() for ch in token):
                continue                    # identifiers and prose are letters-only
            if pub_spans and any(tok.start() < e and tok.end() > b for b, e in pub_spans):
                continue                    # SSH public key
            if _is_checksum_token(token):
                continue                    # SRI hash
            if not is_high_entropy_secret(token):
                continue
            secret_id = _secret_id(token)
            if secret_id in seen_ids:
                continue
            sev, ctx_tags = _context_adjust(file_path, Severity.INFO, rel_path)
            add(
                Finding(
                    id=secret_id, secret_type=SecretType.HIGH_ENTROPY, severity=sev,
                    file_path=file_path, line_number=real_line(idx),
                    masked_value=_mask(token), rule_id="high-entropy-string", tags=ctx_tags,
                    commit_hash=commit_hash, commit_date=commit_date,
                ),
                token,
            )

    # ---- Encoded secrets: decode base64 values and rescan the line with the decoded text ----
    if _depth == 0:
        budget = _MAX_DECODE_TOKENS
        for idx, line in enumerate(lines):
            if budget <= 0:
                break
            if idx in suppressed or len(line) > _MAX_DECODE_LINE or _line_allowed(line):
                continue
            for tok in _B64_TOKEN_RE.finditer(line):
                if budget <= 0:
                    break
                if any(tok.start() < e and tok.end() > s for s, e in line_spans.get(idx, [])):
                    continue  # already recognised by a named rule (JWT segment, key, ...)
                budget -= 1
                decoded = _try_b64_text(tok.group())
                if decoded is None:
                    continue
                rebuilt = line[:tok.start()] + decoded.replace("\n", " ").replace("\r", " ") + line[tok.end():]
                sub_findings, sub_raw = scan_content(
                    rebuilt, file_path, line_map=[real_line(idx)],
                    commit_hash=commit_hash, commit_date=commit_date,
                    _depth=1, _entropy=False, rel_path=rel_path,
                )
                for sf in sub_findings:
                    if sf.id in seen_ids:
                        continue
                    sf.tags = [*sf.tags, "decoded-base64"]
                    add(sf, sub_raw[sf.id])

    if paired_secrets:
        # The secret half of an AWS/Twilio credential is reported once, with its key/SID.
        drop = {
            f.id for f in findings
            if f.secret_type in (SecretType.HIGH_ENTROPY, SecretType.GENERIC)
            and raw_values.get(f.id) in paired_secrets
        }
        findings = [f for f in findings if f.id not in drop]
        for fid in drop:
            raw_values.pop(fid, None)

    return findings, raw_values


# ---------------------------------------------------------------------------
# Files and directories
# ---------------------------------------------------------------------------

@dataclass
class ScanStats:
    files_scanned: int = 0
    skipped_large: int = 0
    skipped_binary: int = 0
    skipped_symlinks: int = 0
    unreadable: int = 0
    archives_scanned: int = 0
    notes: list[str] = field(default_factory=list)

    @property
    def files_skipped(self) -> int:
        return self.skipped_large + self.skipped_binary + self.skipped_symlinks + self.unreadable

    def warnings(self) -> list[str]:
        out = []
        if self.skipped_large:
            out.append(f"{self.skipped_large} file(s) skipped: larger than the size limit")
        if self.skipped_binary:
            out.append(f"{self.skipped_binary} binary file(s) skipped")
        if self.skipped_symlinks:
            out.append(f"{self.skipped_symlinks} symlink(s) not followed")
        if self.unreadable:
            out.append(f"{self.unreadable} file(s) could not be read (permissions/IO error)")
        out.extend(self.notes)
        return out


def _decode_bytes(data: bytes) -> Optional[str]:
    """Decode file bytes to text, or return None when the file is really binary.

    Windows PowerShell's ``>`` redirection and many editors write UTF-16, whose ASCII characters
    are separated by NUL bytes; treating every NUL as "binary" hides secrets in such files. A BOM
    (byte-order mark) names the encoding exactly; without one, UTF-16 is recognised by NULs
    appearing in every other byte and the decoded text being printable.
    """
    head = data[:8192]
    if head.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return data.decode("utf-32", errors="ignore")
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="ignore")
    if head.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig", errors="ignore")
    if b"\x00" not in head:
        return data.decode("utf-8", errors="ignore")
    even, odd = head[0::2], head[1::2]
    for codec, zeros, other in (("utf-16-le", odd, even), ("utf-16-be", even, odd)):
        if len(zeros) >= 4 and zeros.count(0) >= 0.6 * len(zeros) and other.count(0) == 0:
            text = data.decode(codec, errors="ignore")
            printable = sum(ch.isprintable() or ch in "\n\r\t" for ch in text[:4096])
            if text and printable / len(text[:4096]) >= 0.9:
                return text
    return None


def _read_text(path: Path, max_size: int, stats: ScanStats) -> Optional[str]:
    try:
        size = path.stat().st_size
        if size > max_size:
            stats.skipped_large += 1
            return None
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        stats.unreadable += 1
        return None
    text = _decode_bytes(data)
    if text is None:
        stats.skipped_binary += 1
    return text


def scan_file(file_path: Path, max_file_size: int = DEFAULT_MAX_FILE_SIZE):
    """Scan one explicitly-named file. Directory/extension skip rules are not applied
    (the caller asked for this file), but binary and oversized files are still refused."""
    file_path = Path(file_path)
    stats = ScanStats()
    text = _read_text(file_path, max_file_size, stats)
    if text is None:
        return [], {}
    return scan_content(text, str(file_path), rel_path=file_path.name)


def _init_worker(custom_patterns) -> None:
    """Worker-process initializer: custom rules live in module state, so re-register them."""
    register_custom_patterns(custom_patterns)


def _scan_chunk(args):
    """Scan a batch of files. Top-level so it can be pickled and run in a worker process.

    Returns one tuple per file: (path, large, binary, unreadable, findings, raw_values).
    """
    paths, max_size, root = args
    out = []
    for path in paths:
        st = ScanStats()
        text = _read_text(Path(path), max_size, st)
        if text is None:
            out.append((path, st.skipped_large, st.skipped_binary, st.unreadable, [], {}))
        else:
            try:
                rel = Path(path).relative_to(root).as_posix()
            except ValueError:
                rel = Path(path).name
            findings, raw = scan_content(text, path, rel_path=rel)
            out.append((path, 0, 0, 0, findings, raw))
    return out


def resolve_jobs(jobs: Optional[int], n_files: int, threshold: int = PARALLEL_THRESHOLD) -> int:
    """Number of worker processes. ``None``/0 = automatic: sequential for small trees."""
    if not jobs:
        if n_files < threshold:
            return 1
        return max(1, min(os.cpu_count() or 1, MAX_AUTO_WORKERS))
    return max(1, int(jobs))


def scan_archive_ex(path: Path, limits: Optional[ArchiveLimits] = None, image: Optional[bool] = None):
    """Scan the inside of one archive or Docker/OCI image tarball (nothing is extracted to disk).

    Returns ``(findings, raw_values, members_scanned, notes)``. ``image=None`` auto-detects an
    image tarball. A finding's ``file_path`` reads ``archive!/member`` (or ``image!layerN!/file``).
    """
    path = Path(path)
    if image is None:
        image = is_image_tar(path)
    state, members = (iter_image if image else iter_archive)(path, limits)
    findings: list[Finding] = []
    raw_values: dict[str, str] = {}
    scanned = 0
    for display, data in members:
        text = _decode_bytes(data)
        if text is None:
            continue
        inner = display.rsplit("!/", 1)[-1] if "!/" in display else ""
        if inner and _should_skip(Path(inner)):
            continue
        f, r = scan_content(text, display, rel_path=inner or display)
        findings.extend(f)
        raw_values.update(r)
        scanned += 1
    notes = list(state.notes)
    if state.stopped:
        notes.append(f"{path.name}: stopped reading ({state.stopped}); the rest was not scanned")
    if state.skipped_large:
        notes.append(f"{path.name}: {state.skipped_large} member(s) skipped: larger than the size limit")
    if state.skipped_encrypted:
        notes.append(f"{path.name}: {state.skipped_encrypted} encrypted member(s) could not be read")
    if state.unreadable:
        why = "; ".join(state.reasons[:3])
        notes.append(f"{path.name}: {state.unreadable} member(s) or archive(s) could not be read ({why})")
    if state.permission_denied:
        notes.append(
            f"{path.name}: permission denied. A file written with sudo (for example docker save -o) belongs "
            f"to root: run   sudo chown $USER {path}"
        )
    return findings, raw_values, scanned, notes


def scan_directory_ex(
    directory: Path,
    max_file_size: int = DEFAULT_MAX_FILE_SIZE,
    jobs: Optional[int] = None,
    parallel_threshold: int = PARALLEL_THRESHOLD,
    scan_archives: bool = False,
):
    """Scan a directory tree. Returns (findings, raw_values, ScanStats).

    ``jobs``: 1 = single process, N = N worker processes, None/0 = automatic (parallel only for
    trees of at least ``parallel_threshold`` files). Results are identical for every setting;
    if worker processes cannot be started the scan silently falls back to one process.
    """
    directory = Path(directory)
    load_ignore_patterns_for_root(directory)
    stats = ScanStats()

    candidates: list[str] = []
    archives: list[Path] = []
    for root, dirs, files in os.walk(directory, followlinks=False):
        root_path = Path(root)
        rel_root = root_path.relative_to(directory)
        dirs[:] = sorted(
            d for d in dirs if not _should_skip_dir(rel_root / d, root_path / d)
        )
        for fname in sorted(files):
            fpath = root_path / fname
            try:
                is_link = fpath.is_symlink()
            except OSError:           # listed but not inspectable (permissions): count it, keep going
                stats.unreadable += 1
                continue
            if is_link:
                stats.skipped_symlinks += 1
                continue
            if scan_archives and is_archive_name(fname):
                if not _ignored_by_spec((rel_root / fname).as_posix()):
                    archives.append(fpath)
                continue
            if _should_skip(rel_root / fname):
                continue
            candidates.append(str(fpath))

    workers = resolve_jobs(jobs, len(candidates), parallel_threshold)
    results = None
    if workers > 1 and len(candidates) > 1:
        size = max(10, len(candidates) // (workers * 8))
        chunks = [(candidates[i:i + size], max_file_size, str(directory)) for i in range(0, len(candidates), size)]
        try:
            # "spawn" (not fork): the CLI runs this while a progress-spinner thread is alive, and
            # forking a multi-threaded process can deadlock. Spawn is also the Windows default.
            with ProcessPoolExecutor(
                max_workers=workers,
                mp_context=multiprocessing.get_context("spawn"),
                initializer=_init_worker,
                initargs=(get_custom_patterns(),),
            ) as pool:
                results = [row for batch in pool.map(_scan_chunk, chunks) for row in batch]
        except Exception as exc:  # no fork/spawn permission, broken pool, pickling...
            results = None
            stats.notes.append(
                f"Parallel scanning was unavailable ({type(exc).__name__}); scanned with one process."
            )
    if results is None:
        results = _scan_chunk((candidates, max_file_size, str(directory)))

    findings: list[Finding] = []
    raw_values: dict[str, str] = {}
    for _path, large, binary, unreadable, f, r in results:
        stats.skipped_large += large
        stats.skipped_binary += binary
        stats.unreadable += unreadable
        if not (large or binary or unreadable):
            stats.files_scanned += 1
        findings.extend(f)
        raw_values.update(r)
    for archive in archives:
        f, r, members, notes = scan_archive_ex(archive)
        findings.extend(f)
        raw_values.update(r)
        stats.files_scanned += members
        stats.archives_scanned += 1
        stats.notes.extend(notes)
    return findings, raw_values, stats


def scan_directory(directory: Path):
    """Backward-compatible wrapper: returns (findings, raw_values, files_scanned)."""
    findings, raw_values, stats = scan_directory_ex(directory)
    return findings, raw_values, stats.files_scanned
