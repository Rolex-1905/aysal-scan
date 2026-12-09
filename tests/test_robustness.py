"""Confidence scoring, and seeded randomized tests that try to break the scanner.

The randomized tests use fixed seeds (no extra dependency, fully repeatable). They assert the
invariants that matter for a security tool: never crash on hostile input, and never put a raw
secret in any finding.
"""
from __future__ import annotations

import io
import json
import random
import string
import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aysal_scan.cli import app
from aysal_scan.models import BlastRadiusResult, Finding, SecretType, Severity
from aysal_scan.scanner import file_scanner as fs
from aysal_scan.scanner.file_scanner import (
    _decode_bytes, configure_ignore, scan_archive_ex, scan_content, scan_directory_ex,
)
from aysal_scan.scanner.patterns import PATTERNS, db_url_parts, derive_keywords, register_custom_patterns
from aysal_scan.scoring import apply_scores, confidence_of, confidence_rank

runner = CliRunner(env={"NO_COLOR": "1", "TERM": "dumb"})
STRIPE = "sk_live_" + "a1B2c3D4" * 3
A = "aB3dE5gH7jK9mN1pQ3rS5tU7vW9xY1zA3bC5dE7fG9hJ1kL3mN5"


@pytest.fixture(autouse=True)
def _reset():
    configure_ignore(None, False)
    register_custom_patterns([])
    yield
    configure_ignore(None, False)
    register_custom_patterns([])


def conf(text, name="x.env"):
    f, _ = scan_content(text, name)
    return {x.rule_id: x.confidence for x in apply_scores(f)}


# ---------------------------------------------------------------------------
# Confidence
# ---------------------------------------------------------------------------

def test_provider_format_rules_are_high_generic_medium_entropy_low():
    assert conf(f"S={STRIPE}")["stripe-live-secret-key"] == "high"
    assert conf(f"db_password = '{A[:16]}'")["generic-secret-assignment"] == "medium"
    got = conf(f"blob = '{A}'")
    assert got.get("high-entropy-string", "low") == "low"


def test_example_files_and_build_folders_lower_confidence_one_level():
    f, _ = scan_content(f"S={STRIPE}", "dist/.env", rel_path="dist/.env")
    assert apply_scores(f)[0].confidence == "medium"                      # build-artifact
    f, _ = scan_content(f"S={STRIPE}", ".env.example", rel_path=".env.example")
    assert apply_scores(f)[0].confidence == "medium"                      # example-file
    f, _ = scan_content(f"db_password = '{A[:16]}'", "dist/a.env", rel_path="dist/a.env")
    assert apply_scores(f)[0].confidence == "low"


def test_documentation_sample_keys_are_low_confidence():
    f, _ = scan_content("K=AKIAIOSFODNN7EXAMPLE", "x.env")
    assert apply_scores(f)[0].confidence == "low"


def test_jwt_is_medium():
    jwt = "eyJ" + A[:20] + "." + A[:20] + "." + A[:20]
    assert conf(f"T={jwt}", "x.txt").get("jwt") == "medium"


def test_a_provider_answer_makes_it_high_whatever_the_rule():
    f, _ = scan_content(f"db_password = '{A[:16]}'", "x.env")
    f[0].blast_radius = BlastRadiusResult(is_active=False, check_performed=True)
    assert confidence_of(f[0]) == "high"
    f[0].blast_radius = BlastRadiusResult(is_active=None, check_performed=False)
    assert confidence_of(f[0]) == "medium"


def test_confidence_rank():
    assert [confidence_rank(x) for x in ("low", "MEDIUM", "high", None, "bogus")] == [0, 1, 2, 0, 0]


def test_min_confidence_filters_and_explains(tmp_path):
    (tmp_path / "a.env").write_text(f"db_password = '{A[:16]}'\nS={STRIPE}\n", encoding="utf-8")
    base = ["scan", str(tmp_path), "--no-blast-radius", "--fail-on", "MEDIUM", "--min-severity", "INFO"]
    assert runner.invoke(app, base).exit_code == 1
    high = runner.invoke(app, base + ["--min-confidence", "high"])
    assert high.exit_code == 1 and "below --min-confidence" in high.output     # stripe stays: still fails
    (tmp_path / "a.env").write_text(f"db_password = '{A[:16]}'\n", encoding="utf-8")
    quiet = runner.invoke(app, base + ["--min-confidence", "high"])
    assert quiet.exit_code == 0 and "left out of the results" in quiet.output
    assert runner.invoke(app, base + ["--min-confidence", "bogus"]).exit_code == 2


def test_confidence_appears_in_every_report(tmp_path):
    (tmp_path / "a.env").write_text(f"S={STRIPE}\n", encoding="utf-8")
    out = tmp_path / "o"
    out.mkdir()
    r = runner.invoke(app, ["scan", str(tmp_path / "a.env"), "--no-blast-radius", "--report", "json",
                            "--output", str(out / "r.json"), "--output-sarif", str(out / "r.sarif"),
                            "--output-markdown", str(out / "r.md")])
    assert r.exit_code == 1
    data = json.loads((out / "r.json").read_text(encoding="utf-8"))
    assert data["schema_version"] == "1.2" and data["findings"][0]["confidence"] == "high"
    assert json.loads((out / "r.sarif").read_text(encoding="utf-8"))["runs"][0]["results"][0]["properties"]["confidence"] == "high"
    assert "Confidence" in (out / "r.md").read_text(encoding="utf-8")
    html = runner.invoke(app, ["scan", str(tmp_path / "a.env"), "--no-blast-radius", "--report", "html",
                               "--output", str(out / "r.html")])
    assert "confidence: high" in (out / "r.html").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Randomized robustness (fixed seeds)
# ---------------------------------------------------------------------------

TRICKY = ["password", "secret", "token", "api_key", "key", "=", ":", "'", '"', "`", "@", "/", "?", "&", "://",
          "postgres://", "AKIA", "ASIA", "ghp_", "sk-", "sk_live_", "eyJ", "-----BEGIN ", "PRIVATE KEY-----",
          "xoxb-", "SG.", "npm_", "AIza", "Bearer ", " ", "  ", "\t", "\r", "\n", "(", ")", "{", "}", "[", "]",
          "\\", "%", "$", "#", "EXAMPLE", "==", "\u00e9", "\u0000", "\ufeff", "http://", "https://hooks.slack.com/services/"]


def random_text(rng: random.Random, pieces=60) -> str:
    out = []
    for _ in range(rng.randint(1, pieces)):
        k = rng.random()
        if k < 0.45:
            out.append(rng.choice(TRICKY))
        elif k < 0.75:
            out.append("".join(rng.choice(string.ascii_letters + string.digits + "+/=_-") for _ in range(rng.randint(1, 60))))
        elif k < 0.85:
            out.append(A[: rng.randint(8, 52)])
        else:
            out.append(STRIPE)
    return "".join(out)


@pytest.mark.parametrize("seed", range(6))
def test_scan_content_never_crashes_and_never_leaks_a_raw_secret(seed):
    rng = random.Random(seed)
    for _ in range(150):
        text = random_text(rng)
        for name in ("x.env", "m.py", "a.json", "c.yaml"):
            findings, raw = scan_content(text, name)
            for f in findings:
                blob = f.model_dump_json()
                secret = raw.get(f.id, "")
                if len(secret) > 12:
                    assert secret not in blob, (name, text[:200])
                assert f.masked_value
                assert (f.line_number or 1) >= 1


def test_every_rule_survives_random_text():
    rng = random.Random(99)
    for _ in range(300):
        text = random_text(rng)
        for p in PATTERNS:
            for _m in p.pattern.finditer(text):
                pass


def test_database_url_parser_never_crashes():
    rng = random.Random(5)
    for _ in range(3000):
        s = random_text(rng, 12)
        parts = db_url_parts(s)
        if parts is not None:
            user, start, end, host = parts
            assert 0 <= start <= end <= len(s) and isinstance(host, str)


def test_decoder_never_crashes_on_random_bytes():
    rng = random.Random(7)
    for _ in range(2000):
        data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 300)))
        assert _decode_bytes(data) is None or isinstance(_decode_bytes(data), str)
    for prefix in (b"\xff\xfe", b"\xfe\xff", b"\xef\xbb\xbf", b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff"):
        for _ in range(200):
            data = prefix + bytes(rng.randrange(256) for _ in range(rng.randint(0, 100)))
            _decode_bytes(data)


def test_keyword_derivation_never_crashes_on_random_regex_text():
    rng = random.Random(3)
    pieces = list("abcXYZ019_-:/@=~%|()[]{}?*+.\\^$") + ["(?i)", "(?<!", "(?:", "\\."]
    for _ in range(3000):
        derive_keywords("".join(rng.choice(pieces) for _ in range(rng.randint(0, 30))))


def _valid_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("conf/.env", f"STRIPE={STRIPE}\n")
        zf.writestr("a/b.txt", "hello\n" * 50)
    return buf.getvalue()


def test_damaged_archives_never_crash(tmp_path):
    rng = random.Random(11)
    good = _valid_zip()
    for i in range(150):
        data = bytearray(good)
        mode = i % 3
        if mode == 0:
            data = data[: rng.randint(0, len(data))]                    # truncated
        elif mode == 1:
            for _ in range(rng.randint(1, 12)):                         # flipped bytes
                data[rng.randrange(len(data))] = rng.randrange(256)
        else:
            data = bytearray(rng.randrange(256) for _ in range(rng.randint(0, 400)))   # noise
        p = tmp_path / f"f{i}.zip"
        p.write_bytes(bytes(data))
        scan_archive_ex(p)
    for i in range(60):
        p = tmp_path / f"t{i}.tar.gz"
        p.write_bytes(bytes(rng.randrange(256) for _ in range(rng.randint(0, 300))))
        scan_archive_ex(p)


def test_random_ignore_files_never_crash_a_scan(tmp_path):
    rng = random.Random(13)
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.env").write_text(f"S={STRIPE}\n", encoding="utf-8")
    pieces = ["*", "**", "/", "!", "#", "src/", "a.env", "[", "]", "\\", "?", "  ", "\n", ".", "**/", "!src/a.env"]
    for _ in range(60):
        (tmp_path / "AysalScanignore").write_text(
            "".join(rng.choice(pieces) for _ in range(rng.randint(0, 20))), encoding="utf-8")
        scan_directory_ex(tmp_path)


def test_hostile_filenames_do_not_break_a_scan(tmp_path):
    for name in ["a b.env", "ünï.env", "-rf.env", "--help.env", "x" * 200 + ".env", "a'b\".env", "$(id).env", "`id`.env"]:
        try:
            (tmp_path / name).write_text(f"S={STRIPE}\n", encoding="utf-8")
        except OSError:
            continue
    findings, _, stats = scan_directory_ex(tmp_path)
    assert findings and stats.files_scanned >= 5


def test_invalid_ignore_patterns_are_skipped_and_reported_not_fatal(tmp_path):
    (tmp_path / "a.env").write_text(f"S={STRIPE}\n", encoding="utf-8")
    (tmp_path / "b.log").write_text("x\n", encoding="utf-8")
    (tmp_path / "AysalScanignore").write_text("\\\n*.log\n", encoding="utf-8")        # a lone backslash is invalid
    findings, _, _ = scan_directory_ex(tmp_path)
    assert len(findings) == 1                                         # the valid *.log rule still works
    notes = " ".join(fs.ignore_warnings())
    assert "1 invalid pattern(s)" in notes and "skipped" in notes


def test_compression_errors_inside_archives_are_reported_not_raised(tmp_path):
    data = bytearray(_valid_zip())
    i = data.index(b"STRIPE") if b"STRIPE" in data else 60      # stored text is deflated: corrupt the stream
    for k in range(40, min(len(data) - 120, 140)):
        data[k] ^= 0xFF
    (tmp_path / "bad.zip").write_bytes(bytes(data))
    findings, _, _, notes = scan_archive_ex(tmp_path / "bad.zip")
    assert isinstance(findings, list)
