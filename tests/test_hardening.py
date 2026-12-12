"""Regression tests for the hardening done in 1.1.0.dev5 (found by probing, not by reading)."""
from __future__ import annotations

import subprocess
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aysal_scan.cli import app
from aysal_scan.models import SecretType, Severity
from aysal_scan.scanner import file_scanner as fs
from aysal_scan.scanner.file_scanner import (
    configure_ignore, ignore_warnings, scan_content, scan_directory_ex,
)
from aysal_scan.scanner.git_utils import scan_commits_ex
from aysal_scan.scanner.offline import aws_account_id
from aysal_scan.scanner.patterns import PATTERNS, derive_keywords, register_custom_patterns

runner = CliRunner(env={"NO_COLOR": "1", "TERM": "dumb"})   # plain text: CI terminals add color codes
STRIPE = "sk_live_" + "a1B2c3D4" * 3
GOOD_KEY = "AKIA" + "QXZKDMPLWTRBNYCF"        # valid base32 body: a well-formed (fake) key id


@pytest.fixture(autouse=True)
def _reset():
    configure_ignore(None, False)
    register_custom_patterns([])
    fs._PREFILTER["enabled"] = True
    yield
    configure_ignore(None, False)
    register_custom_patterns([])
    fs._PREFILTER["enabled"] = True


def types(findings):
    return {f.secret_type for f in findings}


def write(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


# ---------------------------------------------------------------------------
# Run-time safety: a hostile 2 MB line must not hang the scanner
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("unit", ["postgres://a:", "mysql://", "redis://x:", "password=", "a@"])
def test_long_repetitive_lines_are_scanned_in_linear_time(unit):
    line = unit * (400_000 // len(unit))              # about 400 KB on one line
    start = time.perf_counter()
    scan_content(line, "x.txt")
    assert time.perf_counter() - start < 3.0          # was minutes (quadratic) for the database-url rule


def test_database_url_rule_still_matches_realistic_urls():
    f, _ = scan_content("U=postgres://admin:" + "Xy9kLm2Qw" * 20 + "@prod-db.acme-corp.net:5432/app", "x.env")
    assert SecretType.DATABASE_URL in types(f)


# ---------------------------------------------------------------------------
# False positives found on a real tree (installed Python packages)
# ---------------------------------------------------------------------------

def test_aws_documentation_example_key_is_info_and_not_a_leak():
    f, _ = scan_content("K=AKIAIOSFODNN7EXAMPLE\n", "x.env")
    assert [x.severity for x in f] == [Severity.INFO]


def test_real_looking_aws_key_is_still_critical_and_tagged_with_its_account():
    f, _ = scan_content(f"K={GOOD_KEY}\n", "x.env")
    assert f[0].severity == Severity.CRITICAL
    assert any(t.startswith("aws-account:") and len(t) == len("aws-account:") + 12 for t in f[0].tags)


@pytest.mark.parametrize("line", [
    '"SessionToken": "AQoEXAMPLEH4aoAH0gNCAPyJxz4BlCFFxWNE1OPTgk5TthT"',
    '"NextToken": "GpgauEXAMPLEezucl5LV0w==:7GzYJ0nw0DBTJ2J66EoTIIynE6O1uXwQtTRqioJz"',
    '"ARN": "arn:aws:secretsmanager:us-west-2:123456789012:secret:MyTestDatabaseSecret-a1b2c3"',
])
def test_documentation_examples_and_arns_are_not_generic_secrets(line):
    assert SecretType.GENERIC not in types(scan_content(line, "x.json")[0])


@pytest.mark.parametrize("line", [
    "token = b64encode(userpass).decode()",
    "private_key: PKCS7PrivateKeyTypes,",
    "private_key = MLDSA44Ed25519PrivateKey(",
    "self.password = settings_password_value",
])
def test_unquoted_identifiers_in_source_files_are_not_secrets(line):
    assert SecretType.GENERIC not in types(scan_content(line, "mod.py")[0])
    assert SecretType.GENERIC not in types(scan_content(line.replace("self.", ""), "mod.ts")[0])


@pytest.mark.parametrize("line,name", [
    ('token = "aB3dE5gH7jK9mN1pQ3"', "mod.py"),                              # quoted literal
    ('url = "https://x.io/cb?token=aB3dE5gH7jK9mN1pQ3"', "mod.py"),         # token inside a string
    ("API_TOKEN=aB3dE5gH7jK9mN1pQ3", "x.env"),                               # unquoted is the value here
    ("api_key: aB3dE5gH7jK9mN1pQ3", "config.yaml"),
    ("export TOKEN=aB3dE5gH7jK9mN1pQ3", "run.sh"),
])
def test_real_looking_secrets_are_still_found(line, name):
    assert SecretType.GENERIC in types(scan_content(line, name)[0])


def test_a_call_expression_is_never_a_secret_value_even_outside_code_files():
    assert SecretType.GENERIC not in types(scan_content("token = fetch_token_from_vault(x)", "notes.txt")[0])


# ---------------------------------------------------------------------------
# AWS account id read offline from the key id
# ---------------------------------------------------------------------------

def test_aws_account_id_matches_the_documented_value():
    assert aws_account_id("AKIAIOSFODNN7EXAMPLE") == "581039954779"
    assert aws_account_id("ASIA" + "IOSFODNN7EXAMPLE") == "581039954779"    # built at run time: GitHub flags the literal


@pytest.mark.parametrize("bad", ["AKIAI44QH8DHBEXAMPLE", "AKIA", "AKIAIOSFODNN7EXAMPL", "XXXXIOSFODNN7EXAMPLE", "", "AKIA" + "1" * 16])
def test_aws_account_id_rejects_what_is_not_a_key_id(bad):
    assert aws_account_id(bad) is None


# ---------------------------------------------------------------------------
# A repository must not be able to hide its secrets silently
# ---------------------------------------------------------------------------

def test_match_everything_ignore_file_is_reported(tmp_path):
    write(tmp_path, ".env", f"STRIPE={STRIPE}\n")
    write(tmp_path, "AysalScanignore", "*\n")
    findings, _, _ = scan_directory_ex(tmp_path)
    assert findings == []                                     # the file does hide it...
    notes = " ".join(ignore_warnings())
    assert "AysalScanignore" in notes and "--no-ignore-file" in notes   # ...but never silently
    assert "skipped" in notes


def test_ordinary_ignore_file_counts_paths_without_alarm(tmp_path):
    write(tmp_path, "app.log", "x\n")
    write(tmp_path, "src/a.py", "x = 1\n")
    write(tmp_path, "AysalScanignore", "*.log\n")
    scan_directory_ex(tmp_path)
    notes = ignore_warnings()
    assert len(notes) == 1 and "1 path(s)" in notes[0] and "WARNING" not in notes[0]


def test_no_ignore_file_means_no_warning(tmp_path):
    write(tmp_path, "a.py", "x = 1\n")
    scan_directory_ex(tmp_path)
    assert ignore_warnings() == []


def test_cli_shows_the_warning_and_no_ignore_file_removes_it(tmp_path):
    write(tmp_path, ".env", f"STRIPE={STRIPE}\n")
    write(tmp_path, "AysalScanignore", "*\n")
    hidden = runner.invoke(app, ["scan", str(tmp_path), "--no-blast-radius"])
    assert hidden.exit_code == 0 and "--no-ignore-file" in hidden.output
    shown = runner.invoke(app, ["scan", str(tmp_path), "--no-blast-radius", "--no-ignore-file"])
    assert shown.exit_code == 1


# ---------------------------------------------------------------------------
# Commits no branch reaches (deleted branch / force-push)
# ---------------------------------------------------------------------------

def _git(cwd, *a):
    subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True)


@pytest.fixture
def repo_with_deleted_branch(tmp_path):
    _git(tmp_path, "init", "-q", "-b", "main")
    _git(tmp_path, "config", "user.email", "t@t.t")
    _git(tmp_path, "config", "user.name", "t")
    write(tmp_path, "README.md", "hello\n")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "init")
    _git(tmp_path, "checkout", "-q", "-b", "tmp")
    write(tmp_path, "leaked.env", f"STRIPE={STRIPE}\n")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "leak")
    _git(tmp_path, "checkout", "-q", "main")
    _git(tmp_path, "branch", "-D", "tmp")
    _git(tmp_path, "reflog", "expire", "--expire=now", "--all")      # nothing but the object store remains
    return tmp_path


def test_full_history_does_not_see_a_deleted_branch(repo_with_deleted_branch):
    assert scan_commits_ex(repo_with_deleted_branch, all_refs=True).findings == []


def test_include_unreachable_finds_the_deleted_branch_leak(repo_with_deleted_branch):
    result = scan_commits_ex(repo_with_deleted_branch, all_refs=True, include_unreachable=True)
    assert [f.secret_type for f in result.findings] == [SecretType.STRIPE_SECRET]
    assert "unreachable-commit" in result.findings[0].tags
    assert any("unreachable" in w for w in result.warnings)


def test_cli_include_unreachable_needs_full_history(repo_with_deleted_branch):
    out = runner.invoke(app, ["scan", str(repo_with_deleted_branch), "--include-unreachable", "--no-blast-radius"])
    assert out.exit_code == 2 and "--full-history" in out.output
    ok = runner.invoke(app, ["scan", str(repo_with_deleted_branch), "--full-history", "--include-unreachable",
                             "--no-blast-radius"])
    assert ok.exit_code == 1


# ---------------------------------------------------------------------------
# Keyword prefilter: faster, and provably the same answers
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("regex,expected", [
    (r"(?i)(?<![A-Za-z0-9_])sk-(?:proj-)?[A-Za-z0-9]{20,}", ("sk-",)),
    (r"ghp_[a-z]{36}|gho_[a-z]{36}", ()),                    # top-level alternation: no single literal
    (r"(?<![A-Z])SG\.[a-z]{22}", ()),                        # too short to help
    (r"npm_?x[a-z]", ("npm",)),                              # optional character is dropped
    (r"abc[|]def", ("abc",)),                                # a bar inside a class is not alternation
    (r"(?:foo|bar)baz", ()),                                 # starts with a group
    (r"[A-Z]{4}whatever", ()),
])
def test_derive_keywords(regex, expected):
    assert derive_keywords(regex) == expected


def test_every_keyword_is_lower_case_and_most_rules_have_one():
    assert all(k == k.lower() for p in PATTERNS for k in p.keywords)
    assert sum(1 for p in PATTERNS if not p.keywords) <= 5


def _signature(findings, raw):
    return sorted((f.id, f.severity.value, f.secret_type.value, f.file_path, f.line_number,
                   tuple(sorted(f.tags)), len(f.locations)) for f in findings), raw


def test_prefilter_never_changes_results_on_the_projects_own_files():
    root = Path(__file__).resolve().parent.parent
    results = []
    for enabled in (False, True):
        fs._PREFILTER["enabled"] = enabled
        f, raw, _ = scan_directory_ex(root / "aysal_scan", jobs=1)
        f2, raw2, _ = scan_directory_ex(root / "docs", jobs=1)
        results.append((_signature(f, raw), _signature(f2, raw2)))
    assert results[0] == results[1]


def _provider_samples():
    import importlib
    for name in ("tests.test_provider_pack", "test_provider_pack"):
        try:
            return importlib.import_module(name).SAMPLES
        except ImportError:
            continue
    raise AssertionError("cannot import the provider samples")


def _classic_samples():
    a = "aB3dE5gH7jK9mN1pQ3rS5tU7vW9xY1zA3bC5dE7fG9hJ1kL3mN5"
    return {
        "aws": GOOD_KEY,
        "github": "ghp_" + a[:36],
        "stripe": "sk_live_" + "a1B2c3D4" * 3,
        "slack-bot": "xoxb-" + "1" * 11 + "-" + "2" * 11 + "-" + a[:24],
        "sendgrid": "SG." + a[:22] + "." + a[:43],
        "npm": "npm_" + a[:36],
        "google": "AIza" + a[:35],
        "jwt": "eyJ" + a[:20] + "." + a[:20] + "." + a[:20],
        "database": "postgres://admin:" + a[:16] + "@prod-db.acme-corp.net:5432/app",
        "twilio": "AC" + a[:32],
        "slack-webhook": "https://hooks.slack.com/services/" + "T0123ABCD/B0123ABCD/" + a[:24],
        "generic": "api_key = '" + a[:24] + "'",
    }


def test_prefilter_never_changes_results_for_every_provider_sample():
    samples = {**_provider_samples(), **_classic_samples()}
    assert len(samples) >= 30
    for stype, sample in samples.items():
        text = f"SECRET_VALUE={sample}  # twilio\nx = '{sample}'  # twilio\n"
        fs._PREFILTER["enabled"] = False
        off = _signature(*scan_content(text, "config.env"))
        fs._PREFILTER["enabled"] = True
        on = _signature(*scan_content(text, "config.env"))
        assert on == off, stype
        assert on[0], f"sample for {stype} was not detected at all"


def test_custom_rules_without_keywords_always_run():
    import re
    from aysal_scan.scanner.patterns import SecretPattern
    register_custom_patterns([SecretPattern(
        secret_type=SecretType.GENERIC, pattern=re.compile(r"ZQ[0-9]{6}"),
        default_severity=Severity.HIGH, rule_id="custom-zq")])
    f, _ = scan_content("value = ZQ123456\n", "x.txt")
    assert [x.rule_id for x in f] == ["custom-zq"]
