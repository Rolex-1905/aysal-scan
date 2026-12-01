"""Baseline files: accept the findings you know about so scans alert only on NEW ones.

A baseline stores finding ids (hashes) plus masked metadata, never secret values. Each entry may carry
a ``note`` and an ``expires`` date: an expired entry stops suppressing its finding, so accepted risk
is re-raised automatically. Entries that no longer match anything ("stale") are reported so the file
can be cleaned with ``--prune-baseline``.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Iterable, Optional

from aysal_scan import __version__
from aysal_scan.models import Finding

BASELINE_VERSION = 1


class BaselineError(ValueError):
    """The baseline file is missing, unreadable or malformed."""


@dataclass
class BaselineEntry:
    id: str
    secret_type: str = ""
    rule_id: str = ""
    file: str = ""
    severity: str = ""
    added: str = ""
    note: str = ""
    expires: Optional[str] = None

    def is_expired(self, today: date) -> bool:
        if not self.expires:
            return False
        try:
            return datetime.strptime(self.expires[:10], "%Y-%m-%d").date() < today
        except ValueError:
            return False

    def to_json(self) -> dict:
        d = {
            "id": self.id, "type": self.secret_type, "rule": self.rule_id, "file": self.file,
            "severity": self.severity, "added": self.added, "note": self.note,
        }
        if self.expires:
            d["expires"] = self.expires
        return d


@dataclass
class BaselineResult:
    suppressed: int = 0
    expired: list[BaselineEntry] = field(default_factory=list)
    stale: list[BaselineEntry] = field(default_factory=list)

    def warnings(self) -> list[str]:
        out = []
        if self.expired:
            out.append(
                f"{len(self.expired)} baseline entr{'y has' if len(self.expired) == 1 else 'ies have'} "
                "expired and the finding(s) are reported again."
            )
        if self.stale:
            out.append(
                f"{len(self.stale)} baseline entr{'y' if len(self.stale) == 1 else 'ies'} no longer match any "
                "finding (fixed, or outside this scan). Clean up with --write-baseline --prune-baseline."
            )
        return out


def load_baseline(path: Path) -> dict[str, BaselineEntry]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except FileNotFoundError as exc:
        raise BaselineError(f"Baseline file not found: {path}") from exc
    except (OSError, ValueError) as exc:
        raise BaselineError(f"Cannot read baseline {path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        raise BaselineError(f"{path} is not an Aysal-Scan baseline (missing 'entries').")
    if data.get("version", BASELINE_VERSION) > BASELINE_VERSION:
        raise BaselineError(f"{path} was written by a newer version (baseline format {data['version']}).")
    entries: dict[str, BaselineEntry] = {}
    for raw in data["entries"]:
        if not isinstance(raw, dict) or not isinstance(raw.get("id"), str) or not raw["id"]:
            raise BaselineError(f"{path}: every entry needs a string 'id'.")
        entries[raw["id"]] = BaselineEntry(
            id=raw["id"], secret_type=str(raw.get("type", "")), rule_id=str(raw.get("rule", "")),
            file=str(raw.get("file", "")), severity=str(raw.get("severity", "")),
            added=str(raw.get("added", "")), note=str(raw.get("note", "")),
            expires=str(raw["expires"]) if raw.get("expires") else None,
        )
    return entries


def apply_baseline(
    findings: list[Finding],
    entries: dict[str, BaselineEntry],
    today: Optional[date] = None,
) -> tuple[list[Finding], BaselineResult]:
    """Remove baselined findings. Returns ``(remaining_findings, BaselineResult)``."""
    today = today or date.today()
    result = BaselineResult()
    kept: list[Finding] = []
    seen_ids = {f.id for f in findings}
    expired_ids: set[str] = set()
    for f in findings:
        entry = entries.get(f.id)
        if entry is None:
            kept.append(f)
        elif entry.is_expired(today):
            kept.append(f)
            if f.id not in expired_ids:
                expired_ids.add(f.id)
                result.expired.append(entry)
        else:
            result.suppressed += 1
    result.stale = [e for i, e in entries.items() if i not in seen_ids]
    return kept, result


def _relative(path: str, root: Optional[Path]) -> str:
    p = Path(path)
    if root is not None and p.is_absolute():
        try:
            return p.relative_to(root).as_posix()
        except ValueError:
            pass
    return p.as_posix()


def write_baseline(
    path: Path,
    findings: Iterable[Finding],
    existing: Optional[dict[str, BaselineEntry]] = None,
    root: Optional[Path] = None,
    today: Optional[date] = None,
    prune: bool = False,
    present_ids: Optional[set[str]] = None,
) -> tuple[int, int]:
    """Write (merge into) a baseline file. Returns ``(total_entries, newly_added)``.

    ``present_ids`` are ids of every finding that still exists (including ones already baselined);
    with ``prune`` only entries whose id is present or in ``findings`` survive.
    """
    today = today or date.today()
    findings = list(findings)
    entries = dict(existing or {})
    current = {f.id for f in findings} | set(present_ids or ())
    if prune:
        entries = {i: e for i, e in entries.items() if i in current}
    new = 0
    for f in findings:
        if f.id in entries:
            continue
        new += 1
        entries[f.id] = BaselineEntry(
            id=f.id, secret_type=f.secret_type.value, rule_id=f.rule_id or "",
            file=_relative(f.file_path, root), severity=f.severity.value, added=today.isoformat(),
        )
    payload = {
        "version": BASELINE_VERSION,
        "tool_version": __version__,
        "note": "Accepted findings. Contains ids and masked metadata only, never secret values.",
        "entries": [entries[i].to_json() for i in sorted(entries)],
    }
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return len(entries), new
