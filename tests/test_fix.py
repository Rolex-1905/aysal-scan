"""`aysal-scan fix`: safe removal of secrets from the working tree."""
from __future__ import annotations

import json
import os
import stat
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aysal_scan.cli import app
from aysal_scan.fixer import DEFAULT_REPLACEMENT, PEM_PLACEHOLDER, next_steps
from aysal_scan.models import Finding, SecretType, Severity
from aysal_scan.scanner.file_scanner import configure_ignore
from aysal_scan.scanner.patterns import register_custom_patterns

runner = CliRunner()
KEY = "sk_live_" + "a1B2c3D4" * 3
KEY2 = "sk_live_" + "Z9y8X7w6" * 3
TOKEN = "ghp_" + "a1B2" * 9


@pytest.fixture(autouse=True)
def _reset():
    configure_ignore(None, False)
    register_custom_patterns([])
    yield
    configure_ignore(None, False)
    register_custom_patterns([])


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    git(r, "config", "user.email", "t@t.t")
    git(r, "config", "user.name", "t")
    return r


def commit_all(repo, msg="c"):
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", msg)


def fix(repo, *args):
    return runner.invoke(app, ["fix", str(repo), *args])


def pem(seed="A"):
    body = "\n".join(seed * 4 + "bC3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jL5nP7rT9vX1zB3d" for _ in range(3))
    return f"-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----\n"


# ------------------------------------------------------------------ dry run / apply

def test_dry_run_changes_nothing_and_never_prints_the_secret(repo):
    (repo / "a.env").write_text(f"S={KEY}\n")
    commit_all(repo)
    r = fix(repo)
    assert r.exit_code == 0 and "Dry run" in r.output and "1 file(s) would change" in r.output
    assert (repo / "a.env").read_text() == f"S={KEY}\n"
    assert KEY not in "".join(r.output.split())


def test_apply_replaces_the_secret_and_leaves_the_rest_alone(repo):
    (repo / "a.env").write_text(f"A=1\nS={KEY}\nB=2\n")
    commit_all(repo)
    r = fix(repo, "--apply")
    assert r.exit_code == 0 and "Modified 1 file" in r.output
    assert (repo / "a.env").read_text() == f"A=1\nS={DEFAULT_REPLACEMENT}\nB=2\n"
    assert KEY not in "".join(r.output.split())
    assert git(repo, "status", "--porcelain") == "M a.env"            # reversible with git checkout


def test_output_lists_revoke_first_then_history_steps(repo):
    (repo / "a.env").write_text(f"S={KEY}\n")
    commit_all(repo)
    out = fix(repo, "--apply").output
    assert out.index("REVOKE") < out.index("git filter-repo") < out.index("re-clone")
    assert "Stripe" in out and "git push --force" in out


def test_crlf_line_endings_and_file_mode_are_preserved(repo):
    p = repo / "a.sh"
    p.write_bytes(f"echo 1\r\nS={KEY}\r\necho 2\r\n".encode())
    p.chmod(0o755)
    commit_all(repo)
    fix(repo, "--apply")
    assert p.read_bytes() == f"echo 1\r\nS={DEFAULT_REPLACEMENT}\r\necho 2\r\n".encode()
    if os.name != "nt":
        assert p.stat().st_mode & stat.S_IXUSR


def test_non_utf8_bytes_elsewhere_in_the_file_survive(repo):
    p = repo / "a.env"
    p.write_bytes(b"# caf\xe9 \xff\n" + f"S={KEY}\n".encode())
    commit_all(repo)
    fix(repo, "--apply")
    assert p.read_bytes() == b"# caf\xe9 \xff\n" + f"S={DEFAULT_REPLACEMENT}\n".encode()


def test_the_same_secret_in_several_files_and_lines_is_replaced_everywhere(repo):
    (repo / "a.env").write_text(f"X={KEY}\nY={KEY}\n")
    (repo / "sub").mkdir()
    (repo / "sub" / "b.env").write_text(f"Z={KEY}\n")
    commit_all(repo)
    out = fix(repo, "--apply").output
    assert "Modified 2 file" in out
    assert KEY not in (repo / "a.env").read_text() + (repo / "sub" / "b.env").read_text()


def test_custom_replacement_text(repo):
    (repo / "a.env").write_text(f"S={KEY}\n")
    commit_all(repo)
    fix(repo, "--apply", "--replacement", "${STRIPE_KEY}")
    assert (repo / "a.env").read_text() == "S=${STRIPE_KEY}\n"


def test_after_a_fix_a_rescan_is_clean(repo):
    (repo / "a.env").write_text(f"S={KEY}\n")
    commit_all(repo)
    fix(repo, "--apply")
    assert runner.invoke(app, ["scan", str(repo), "--no-blast-radius"]).exit_code == 0


def test_nothing_to_fix(repo):
    (repo / "a.txt").write_text("hello\n")
    commit_all(repo)
    assert "Nothing to fix" in fix(repo, "--apply").output


def test_min_severity_is_respected(repo):
    (repo / "a.yml").write_text("U=postgres://app:S3cretPw9xyz@localhost:5432/app\n")   # MEDIUM (local host)
    commit_all(repo)
    assert "Nothing to fix" in fix(repo, "--apply").output
    assert "Modified 1 file" in fix(repo, "--apply", "--min-severity", "MEDIUM").output


# ------------------------------------------------------------------ safety

def test_dirty_files_are_refused_and_left_untouched(repo):
    (repo / "a.env").write_text(f"S={KEY}\n")
    commit_all(repo)
    (repo / "a.env").write_text(f"S={KEY}\n# uncommitted edit\n")
    r = fix(repo, "--apply")
    assert r.exit_code == 2 and "Refusing" in r.output and "dirty" in r.output
    assert KEY in (repo / "a.env").read_text()


def test_untracked_files_are_refused(repo):
    (repo / "seed.txt").write_text("x\n")
    commit_all(repo)
    (repo / "new.env").write_text(f"S={KEY}\n")
    r = fix(repo, "--apply")
    assert r.exit_code == 2 and "untracked" in r.output and KEY in (repo / "new.env").read_text()


def test_force_overrides_the_git_safety_check(repo):
    (repo / "seed.txt").write_text("x\n")
    commit_all(repo)
    (repo / "new.env").write_text(f"S={KEY}\n")
    assert fix(repo, "--apply", "--force").exit_code == 0
    assert KEY not in (repo / "new.env").read_text()


def test_outside_git_requires_force(tmp_path):
    d = tmp_path / "plain"
    d.mkdir()
    (d / "a.env").write_text(f"S={KEY}\n")
    r = runner.invoke(app, ["fix", str(d), "--apply"])
    assert r.exit_code == 2 and KEY in (d / "a.env").read_text()
    assert runner.invoke(app, ["fix", str(d), "--apply", "--force"]).exit_code == 0


def test_not_a_directory_exits_2(tmp_path):
    f = tmp_path / "a.env"
    f.write_text("x")
    assert runner.invoke(app, ["fix", str(f)]).exit_code == 2
    assert runner.invoke(app, ["fix", str(tmp_path / "missing")]).exit_code == 2


def test_ignored_files_are_not_touched(repo):
    (repo / "AysalScanignore").write_text("skipme.env\n")
    (repo / "skipme.env").write_text(f"S={KEY}\n")
    commit_all(repo)
    assert "Nothing to fix" in fix(repo, "--apply").output
    assert KEY in (repo / "skipme.env").read_text()


# ------------------------------------------------------------------ secret kinds

def test_aws_key_pair_both_halves_are_replaced(repo):
    akid, secret = "AKIA" + "Q7W3E5R9T1Y2U4I6", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    (repo / "aws.env").write_text(f"AWS_ACCESS_KEY_ID={akid}\nAWS_SECRET_ACCESS_KEY={secret}\n")
    commit_all(repo)
    fix(repo, "--apply")
    text = (repo / "aws.env").read_text()
    assert akid not in text and secret not in text and text.count(DEFAULT_REPLACEMENT) == 2


def test_database_url_only_the_password_is_redacted(repo):
    (repo / "db.yml").write_text("url: postgres://app:S3cretPw9xyz@db.prod.acme-corp.net:5432/app\n")
    commit_all(repo)
    fix(repo, "--apply")
    assert (repo / "db.yml").read_text() == f"url: postgres://app:{DEFAULT_REPLACEMENT}@db.prod.acme-corp.net:5432/app\n"


def test_private_key_block_is_replaced_and_surroundings_kept(repo):
    (repo / "k.pem").write_text("# my key\n" + pem() + "# end of file\n")
    commit_all(repo)
    fix(repo, "--apply")
    text = (repo / "k.pem").read_text()
    assert text == f"# my key\n{PEM_PLACEHOLDER}\n# end of file\n"


def test_two_different_private_keys_are_both_removed(repo):
    (repo / "a.pem").write_text(pem("A"))
    (repo / "b.pem").write_text(pem("Z"))
    commit_all(repo)
    fix(repo, "--apply")
    assert "bC3dE5" not in (repo / "a.pem").read_text() + (repo / "b.pem").read_text()


def test_json_escaped_single_line_key_keeps_the_rest_of_the_line(repo):
    body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC" * 2
    (repo / "creds.json").write_text('{"private_key": "-----BEGIN PRIVATE KEY-----\\n' + body + '\\n-----END PRIVATE KEY-----\\n", "x": 1}\n')
    commit_all(repo)
    fix(repo, "--apply")
    text = (repo / "creds.json").read_text()
    assert body not in text and '"x": 1' in text and text.startswith('{"private_key": "' + PEM_PLACEHOLDER)


def test_base64_encoded_secrets_are_left_for_manual_review(repo):
    import base64
    enc = base64.b64encode(KEY.encode()).decode()
    (repo / "s.yaml").write_text(f"data:\n  token: {enc}\n")
    commit_all(repo)
    r = fix(repo, "--apply")
    assert r.exit_code == 1 and "Manual" in r.output and "base64" in r.output
    assert enc in (repo / "s.yaml").read_text()


def test_gcp_service_account_is_manual(repo):
    sa = json.dumps({"type": "service_account", "project_id": "p", "private_key_id": "k1",
                     "client_email": "sa@p.iam.gserviceaccount.com",
                     "private_key": "-----BEGIN PRIVATE KEY-----\n" + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC" * 2 + "\n-----END PRIVATE KEY-----\n"}, indent=2)
    (repo / "sa.json").write_text(sa)
    commit_all(repo)
    r = fix(repo, "--apply")
    assert r.exit_code == 1 and "Google Cloud" in r.output and (repo / "sa.json").read_text() == sa


# ------------------------------------------------------------------ history clean-up files

def test_write_replacements_contains_the_secret_and_is_private(repo, tmp_path):
    (repo / "a.env").write_text(f"S={KEY}\n")
    commit_all(repo)
    out = tmp_path / "outside" / "replacements.txt"
    r = fix(repo, "--write-replacements", str(out))
    assert out.read_text() == f"literal:{KEY}==>{DEFAULT_REPLACEMENT}\n"
    flat = "".join(r.output.split())               # Rich wraps long paths across lines
    assert KEY not in flat and "CONTAINSSECRETS" in flat and "".join(str(out).split()) in flat
    if os.name != "nt":
        assert stat.S_IMODE(out.stat().st_mode) == 0o600


def test_write_replacements_inside_the_repo_is_refused(repo):
    (repo / "a.env").write_text(f"S={KEY}\n")
    commit_all(repo)
    r = fix(repo, "--write-replacements", str(repo / "replacements.txt"))
    assert r.exit_code == 2 and not (repo / "replacements.txt").exists()


def test_private_key_lines_go_into_the_replacements_file(repo, tmp_path):
    (repo / "k.pem").write_text(pem())
    commit_all(repo)
    out = tmp_path / "r.txt"
    fix(repo, "--write-replacements", str(out))
    lines = out.read_text().splitlines()
    assert len(lines) == 3 and all(l.startswith("literal:AAAAbC3dE5") for l in lines)


def test_include_history_collects_secrets_that_were_already_removed(repo, tmp_path):
    (repo / "old.env").write_text(f"S={KEY2}\n")
    commit_all(repo, "leak")
    (repo / "old.env").write_text("S=removed\n")
    commit_all(repo, "remove")
    (repo / "now.env").write_text(f"S={KEY}\n")
    commit_all(repo, "another")
    out = tmp_path / "r.txt"
    r = fix(repo, "--include-history", "--write-replacements", str(out))
    rules = out.read_text()
    assert f"literal:{KEY}==>" in rules and f"literal:{KEY2}==>" in rules     # tree + history-only
    assert KEY2 not in r.output


def test_history_only_private_key_suggests_dropping_the_file(repo):
    (repo / "k.pem").write_text(pem())
    commit_all(repo, "leak")
    git(repo, "rm", "-q", "k.pem")
    commit_all(repo, "remove")
    r = fix(repo, "--include-history")
    assert "--path k.pem --invert-paths" in r.output.replace("\n", " ")


def test_include_history_outside_git_exits_2(tmp_path):
    (tmp_path / "a.env").write_text(f"S={KEY}\n")
    assert runner.invoke(app, ["fix", str(tmp_path), "--include-history"]).exit_code == 2


# ------------------------------------------------------------------ next steps text

def test_next_steps_deduplicates_providers_and_puts_revoke_first():
    fs = [Finding(id=str(i), secret_type=SecretType.GITHUB_TOKEN, severity=Severity.HIGH, file_path="a", masked_value="m")
          for i in range(3)]
    steps = next_steps(fs, None)
    assert steps[0].startswith("1. REVOKE") and sum("GitHub Token" in s for s in steps) == 1
    assert any("<replacements-file>" in s for s in steps)
