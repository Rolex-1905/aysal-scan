"""Baseline files: accept known findings, alert only on new ones."""
from __future__ import annotations

import json
from datetime import date

import pytest
from typer.testing import CliRunner

from aysal_scan.baseline import (
    BaselineEntry, BaselineError, apply_baseline, load_baseline, write_baseline,
)
from aysal_scan.cli import app
from aysal_scan.models import Finding, SecretType, Severity
from aysal_scan.scanner.file_scanner import configure_ignore
from aysal_scan.scanner.patterns import register_custom_patterns

runner = CliRunner()
KEY1 = "sk_live_" + "a1B2c3D4" * 3
KEY2 = "sk_live_" + "Z9y8X7w6" * 3


@pytest.fixture(autouse=True)
def _reset():
    configure_ignore(None, False)
    register_custom_patterns([])
    yield
    configure_ignore(None, False)
    register_custom_patterns([])


def scan(*args):
    return runner.invoke(app, ["scan", *args, "--no-blast-radius"])


def finding(i="id1", path="a.env"):
    return Finding(id=i, secret_type=SecretType.STRIPE_SECRET, severity=Severity.CRITICAL,
                   file_path=path, line_number=1, masked_value="sk_l****", rule_id="stripe-live-secret-key")


@pytest.fixture
def proj(tmp_path):
    p = tmp_path / "proj"
    p.mkdir()
    (p / "old.env").write_text(f"S={KEY1}\n")
    return p


# ------------------------------------------------------------------ unit level

def test_write_then_load_roundtrip_is_stable_and_sorted(tmp_path):
    path = tmp_path / "b.json"
    fs = [finding("bbb"), finding("aaa")]
    assert write_baseline(path, fs, today=date(2026, 1, 1)) == (2, 2)
    first = path.read_text()
    write_baseline(path, fs, existing=load_baseline(path), today=date(2027, 5, 5))
    assert path.read_text() == first                     # idempotent: no churn in version control
    assert [e["id"] for e in json.loads(first)["entries"]] == ["aaa", "bbb"]


def test_rewrite_preserves_notes_and_expiry(tmp_path):
    path = tmp_path / "b.json"
    write_baseline(path, [finding("a")], today=date(2026, 1, 1))
    data = json.loads(path.read_text())
    data["entries"][0].update(note="vendor sample key", expires="2099-01-01")
    path.write_text(json.dumps(data))
    write_baseline(path, [finding("a"), finding("b")], existing=load_baseline(path), today=date(2026, 2, 2))
    entries = load_baseline(path)
    assert entries["a"].note == "vendor sample key" and entries["a"].expires == "2099-01-01"
    assert entries["a"].added == "2026-01-01" and entries["b"].added == "2026-02-02"


def test_apply_suppresses_only_known_ids_and_reports_stale():
    entries = {"a": BaselineEntry(id="a"), "gone": BaselineEntry(id="gone")}
    kept, res = apply_baseline([finding("a"), finding("new")], entries, today=date(2026, 1, 1))
    assert [f.id for f in kept] == ["new"] and res.suppressed == 1
    assert [e.id for e in res.stale] == ["gone"]
    assert "no longer match" in res.warnings()[0]


def test_expired_entry_stops_suppressing_and_warns():
    entries = {"a": BaselineEntry(id="a", expires="2026-01-01")}
    kept, res = apply_baseline([finding("a")], entries, today=date(2026, 6, 1))
    assert [f.id for f in kept] == ["a"] and res.suppressed == 0 and len(res.expired) == 1
    assert "expired" in res.warnings()[0]
    kept, res = apply_baseline([finding("a")], entries, today=date(2025, 12, 31))
    assert kept == [] and res.suppressed == 1             # not yet expired


def test_prune_drops_stale_but_keeps_present_ids(tmp_path):
    path = tmp_path / "b.json"
    write_baseline(path, [finding("keep"), finding("drop")])
    write_baseline(path, [], existing=load_baseline(path), prune=True, present_ids={"keep"})
    assert list(load_baseline(path)) == ["keep"]


@pytest.mark.parametrize("content", ["not json", "[]", '{"entries": "x"}', '{"entries": [{"id": ""}]}',
                                      '{"version": 99, "entries": []}'])
def test_malformed_baselines_are_rejected(tmp_path, content):
    path = tmp_path / "b.json"
    path.write_text(content)
    with pytest.raises(BaselineError):
        load_baseline(path)


def test_missing_baseline_is_an_error(tmp_path):
    with pytest.raises(BaselineError):
        load_baseline(tmp_path / "nope.json")


# ------------------------------------------------------------------ through the CLI

def test_baseline_workflow_end_to_end(proj, tmp_path):
    base = tmp_path / "baseline.json"
    assert scan(str(proj)).exit_code == 1                              # existing leak fails
    r = scan(str(proj), "--write-baseline", str(base))
    assert r.exit_code == 0 and "Baseline written" in r.output and "1 new" in r.output
    assert scan(str(proj), "--baseline", str(base)).exit_code == 0     # accepted: passes
    (proj / "new.env").write_text(f"S={KEY2}\n")
    assert scan(str(proj), "--baseline", str(base)).exit_code == 1     # NEW leak still fails


def test_baseline_never_contains_the_secret_and_uses_relative_paths(proj, tmp_path):
    base = tmp_path / "baseline.json"
    scan(str(proj), "--write-baseline", str(base))
    text = base.read_text()
    assert KEY1 not in text
    assert json.loads(text)["entries"][0]["file"] == "old.env"


def test_baseline_survives_the_line_moving(proj, tmp_path):
    base = tmp_path / "baseline.json"
    scan(str(proj), "--write-baseline", str(base))
    (proj / "old.env").write_text(f"# comment\n# another\nS={KEY1}\n")
    assert scan(str(proj), "--baseline", str(base)).exit_code == 0


def test_baselined_count_is_reported_in_json(proj, tmp_path):
    base = tmp_path / "baseline.json"
    scan(str(proj), "--write-baseline", str(base))
    out = tmp_path / "r.json"
    scan(str(proj), "--baseline", str(base), "--report", "json", "-o", str(out))
    data = json.loads(out.read_text())
    assert data["baselined"] == 1 and data["findings"] == []
    assert data["total_critical"] == 0                                 # accepted findings are not counted


def test_baselined_findings_are_not_verified_over_the_network(proj, tmp_path, monkeypatch):
    (proj / "old.env").write_text("T=ghp_" + "a1B2" * 9 + "\n")
    base = tmp_path / "baseline.json"
    scan(str(proj), "--write-baseline", str(base))
    monkeypatch.setattr("httpx.get", lambda *a, **k: (_ for _ in ()).throw(AssertionError("network used")))
    r = runner.invoke(app, ["scan", str(proj), "--baseline", str(base)])   # blast radius ON
    assert r.exit_code == 0


def test_expired_entry_fails_the_build_again(proj, tmp_path):
    base = tmp_path / "baseline.json"
    scan(str(proj), "--write-baseline", str(base))
    data = json.loads(base.read_text())
    data["entries"][0]["expires"] = "2020-01-01"
    base.write_text(json.dumps(data))
    r = scan(str(proj), "--baseline", str(base))
    assert r.exit_code == 1 and "expired" in r.output.replace("\n", " ")


def test_stale_entries_are_reported_and_pruned(proj, tmp_path):
    base = tmp_path / "baseline.json"
    scan(str(proj), "--write-baseline", str(base))
    (proj / "old.env").write_text("nothing here\n")                    # the leak was fixed
    r = scan(str(proj), "--baseline", str(base))
    assert r.exit_code == 0 and "no longer match" in r.output.replace("\n", " ")
    scan(str(proj), "--baseline", str(base), "--write-baseline", str(base), "--prune-baseline")
    assert json.loads(base.read_text())["entries"] == []


def test_prune_keeps_entries_that_are_still_present(proj, tmp_path):
    base = tmp_path / "baseline.json"
    scan(str(proj), "--write-baseline", str(base))
    scan(str(proj), "--baseline", str(base), "--write-baseline", str(base), "--prune-baseline")
    assert len(json.loads(base.read_text())["entries"]) == 1


def test_bad_or_missing_baseline_exits_2(proj, tmp_path):
    assert scan(str(proj), "--baseline", str(tmp_path / "missing.json")).exit_code == 2
    bad = tmp_path / "bad.json"
    bad.write_text("nope")
    assert scan(str(proj), "--baseline", str(bad)).exit_code == 2


def test_prune_requires_write_baseline(proj):
    assert scan(str(proj), "--prune-baseline").exit_code == 2


def test_baseline_can_come_from_the_config_file(proj, tmp_path):
    base = tmp_path / "baseline.json"
    scan(str(proj), "--write-baseline", str(base))
    cfg = tmp_path / "c.toml"
    cfg.write_text(f'baseline = "{base.as_posix()}"\n')
    assert scan(str(proj), "--config", str(cfg)).exit_code == 0
