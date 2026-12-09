"""Regression tests for the gaps closed in 1.1.0.dev4.

Each test group names the gap it guards. Every fake credential is built at run time so GitHub push
protection never sees a realistic literal in the source.
"""
from __future__ import annotations

import random
import re
import string
import subprocess
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from aysal_scan import blast_radius as br
from aysal_scan.blast_radius.aws import AWSChecker, policy_privilege
from aysal_scan.blast_radius.slack_webhook import SlackWebhookChecker
from aysal_scan.cli import app
from aysal_scan.fixer import _replace_needle
from aysal_scan.models import Finding, SecretType, Severity
from aysal_scan.scanner.entropy import shannon_entropy
from aysal_scan.scanner.file_scanner import (
    configure_ignore, scan_content, scan_directory_ex, scan_file,
)
from aysal_scan.scanner.git_utils import scan_commits_ex
from aysal_scan.scanner.patterns import db_url_parts, register_custom_patterns

runner = CliRunner(env={"NO_COLOR": "1", "TERM": "dumb"})   # plain text: CI terminals add color codes
STRIPE = "sk_live_" + "a1B2c3D4" * 3


@pytest.fixture(autouse=True)
def _reset():
    configure_ignore(None, False)
    register_custom_patterns([])
    br.configure_verification(slack_webhooks=False)
    yield
    configure_ignore(None, False)
    register_custom_patterns([])
    br.configure_verification(slack_webhooks=False)


def types(findings):
    return {f.secret_type for f in findings}


def write(root, rel, text, mode="w"):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, bytes):
        p.write_bytes(text)
    else:
        p.write_text(text, encoding="utf-8")
    return p


def secret40(seed: int = 7) -> str:
    """A random-looking 40 character AWS-style secret key, built at run time."""
    rng = random.Random(seed)
    alphabet = string.ascii_letters + string.digits + "/+"
    while True:
        tok = "".join(rng.choice(alphabet) for _ in range(40))
        if (any(c.isdigit() for c in tok) and any(c.islower() for c in tok)
                and any(c.isupper() for c in tok) and shannon_entropy(tok) >= 4.3):
            return tok


AKIA = "AKIA" + "QX7Z3KD9M2PL8WTR"


# ---------------------------------------------------------------------------
# Gap 1: build/, dist/, vendor/ ... were skipped, hiding real secrets
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("folder", ["build", "dist", "vendor", "coverage", ".next"])
def test_generated_folders_are_scanned_with_lower_severity(tmp_path, folder):
    write(tmp_path, f"{folder}/.env", f"STRIPE={STRIPE}\n")
    findings, _, stats = scan_directory_ex(tmp_path)
    assert len(findings) == 1 and stats.files_scanned == 1
    f = findings[0]
    assert f.secret_type == SecretType.STRIPE_SECRET
    assert f.severity == Severity.HIGH            # CRITICAL lowered one level
    assert "build-artifact" in f.tags


def test_same_secret_outside_generated_folder_keeps_full_severity(tmp_path):
    write(tmp_path, "src/.env", f"STRIPE={STRIPE}\n")
    f = scan_directory_ex(tmp_path)[0][0]
    assert f.severity == Severity.CRITICAL and "build-artifact" not in f.tags


def test_a_parent_folder_called_build_does_not_lower_severity(tmp_path):
    root = tmp_path / "build" / "project"
    write(root, ".env", f"STRIPE={STRIPE}\n")
    f = scan_directory_ex(root)[0][0]
    assert f.severity == Severity.CRITICAL and "build-artifact" not in f.tags


def test_dependency_and_cache_folders_are_still_skipped(tmp_path):
    for folder in ("node_modules/x", ".venv/lib", "__pycache__", ".cache"):
        write(tmp_path, f"{folder}/.env", f"STRIPE={STRIPE}\n")
    findings, _, _ = scan_directory_ex(tmp_path)
    assert findings == []


def test_generated_folder_rule_holds_with_worker_processes(tmp_path):
    write(tmp_path, "dist/.env", f"STRIPE={STRIPE}\n")
    for i in range(5):
        write(tmp_path, f"src/f{i}.txt", "nothing here\n")
    findings, _, _ = scan_directory_ex(tmp_path, jobs=2, parallel_threshold=1)
    assert [f.severity for f in findings] == [Severity.HIGH]


def test_generated_folder_rule_applies_to_git_history(tmp_path):
    def git(*a):
        subprocess.run(["git", *a], cwd=tmp_path, check=True, capture_output=True)
    git("init", "-q", "-b", "main")
    git("config", "user.email", "t@t.t")
    git("config", "user.name", "t")
    write(tmp_path, "dist/.env", f"STRIPE={STRIPE}\n")
    git("add", "-A")
    git("commit", "-q", "-m", "add")
    result = scan_commits_ex(tmp_path, all_refs=True)
    assert [f.severity for f in result.findings] == [Severity.HIGH]
    assert "build-artifact" in result.findings[0].tags


def test_single_file_scan_is_not_lowered(tmp_path):
    p = write(tmp_path, "build/app.env", f"STRIPE={STRIPE}\n")
    assert scan_file(p)[0][0].severity == Severity.CRITICAL


# ---------------------------------------------------------------------------
# Gap 2: database URL whose password contains '@'
# ---------------------------------------------------------------------------

PW = "p@ssw0rd!Xy9"


def test_database_url_with_at_sign_in_password_is_found():
    f, raw = scan_content(f"DATABASE_URL=postgres://admin:{PW}@prod-db.acme-corp.net:5432/app\n", "x.env")
    assert SecretType.DATABASE_URL in types(f)
    assert f[0].severity == Severity.HIGH
    assert raw[f[0].id].startswith("postgres://admin:" + PW + "@prod-db")


def test_database_url_with_at_sign_still_lowers_local_hosts():
    f, _ = scan_content(f"U=postgres://admin:{PW}@localhost:5432/app", "x")
    assert f[0].severity == Severity.MEDIUM


def test_database_url_parts_edge_cases():
    user, start, end, host = db_url_parts(f"mysql://root:{PW}@db.acme-corp.net:3306/x?email=a@b.c")
    assert (user, host) == ("root", "db.acme-corp.net:3306")
    assert f"mysql://root:{PW}@db.acme-corp.net:3306/x"[start:end] == PW
    assert db_url_parts("postgres://host/db") is None
    assert db_url_parts("postgres://user@host/db") is None        # user only, no password
    assert db_url_parts("not a url") is None


def test_database_url_placeholder_with_at_sign_is_still_ignored():
    f, _ = scan_content("U=postgres://user:<password>@prod-db.acme-corp.net/x", "x")
    assert SecretType.DATABASE_URL not in types(f)


def test_fix_redacts_the_whole_password_containing_at_sign():
    url = f"postgres://admin:{PW}@prod-db.acme-corp.net:5432/app"
    finding = Finding(id="i", secret_type=SecretType.DATABASE_URL, severity=Severity.HIGH,
                      file_path="x.env", masked_value="m")
    out, count = _replace_needle(f"DATABASE_URL={url}\n", url, finding, "REDACTED")
    assert count == 1
    assert out == "DATABASE_URL=postgres://admin:REDACTED@prod-db.acme-corp.net:5432/app\n"
    assert "ssw0rd" not in out


# ---------------------------------------------------------------------------
# Gap 3: UTF-16 / UTF-32 / BOM files were skipped as "binary"
# ---------------------------------------------------------------------------

TEXT = f"TOKEN={STRIPE}\n"


@pytest.mark.parametrize("name,data", [
    ("utf16_bom.env", TEXT.encode("utf-16")),                       # PowerShell's > redirection
    ("utf16_le.env", TEXT.encode("utf-16-le")),                     # no BOM
    ("utf16_be.env", TEXT.encode("utf-16-be")),                     # no BOM
    ("utf32.env", TEXT.encode("utf-32")),
    ("utf8_bom.env", b"\xef\xbb\xbf" + TEXT.encode("utf-8")),
    ("utf16_crlf.env", TEXT.replace("\n", "\r\n").encode("utf-16")),
])
def test_encoded_text_files_are_scanned(tmp_path, name, data):
    (tmp_path / name).write_bytes(data)
    findings, _, stats = scan_directory_ex(tmp_path)
    assert SecretType.STRIPE_SECRET in types(findings), name
    assert stats.skipped_binary == 0


def test_real_binary_files_are_still_skipped(tmp_path):
    (tmp_path / "a.dat").write_bytes(b"\x00\x01\x02\x03" * 100 + STRIPE.encode())
    (tmp_path / "b.dat").write_bytes(bytes(range(256)) * 8)
    (tmp_path / "c.dat").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + b"\x00" * 200)
    findings, _, stats = scan_directory_ex(tmp_path)
    assert findings == [] and stats.skipped_binary == 3


def test_utf8_bom_does_not_break_line_anchored_matching(tmp_path):
    (tmp_path / "a.env").write_bytes(b"\xef\xbb\xbf" + TEXT.encode())
    assert scan_directory_ex(tmp_path)[0][0].line_number == 1


# ---------------------------------------------------------------------------
# Gap 4: AWS key id and secret paired only when the secret had a known NAME
# ---------------------------------------------------------------------------

def test_aws_secret_is_paired_by_proximity_under_any_name():
    secret = secret40()
    f, raw = scan_content(f"aws:\n  access_key: {AKIA}\n  secret_key: {secret}\n", "aws.yml")
    assert [x.secret_type for x in f] == [SecretType.AWS_ACCESS_KEY]      # no separate entropy finding
    assert raw[f[0].id] == f"{AKIA}:{secret}"
    assert "paired-by-proximity" in f[0].tags


def test_aws_secret_before_the_key_id_is_paired_too():
    secret = secret40(11)
    f, raw = scan_content(f"SECRET={secret}\nKEY={AKIA}\n", "x.env")
    assert raw[f[0].id] == f"{AKIA}:{secret}"


def test_aws_named_secret_still_wins():
    secret = secret40(3)
    f, raw = scan_content(f"AWS_ACCESS_KEY_ID={AKIA}\nAWS_SECRET_ACCESS_KEY={secret}\n", "x.env")
    assert raw[f[0].id] == f"{AKIA}:{secret}" and "paired-by-proximity" not in f[0].tags


@pytest.mark.parametrize("neighbour", [
    "a" * 7 + "B1" * 16 + "c" * 1,                      # low diversity / entropy
    "0123456789abcdef0123456789abcdef01234567",          # a git commit id (hex)
])
def test_aws_is_not_paired_with_unrelated_looking_values(neighbour):
    f, raw = scan_content(f"k = {AKIA}\ncommit = {neighbour}\n", "x.py")
    aws = next(x for x in f if x.secret_type == SecretType.AWS_ACCESS_KEY)
    assert raw[aws.id] == AKIA


def test_aws_is_not_paired_with_a_value_far_away():
    secret = secret40(5)
    text = f"k = {AKIA}\n" + "x = 1\n" * 4 + f"other = {secret}\n"
    f, raw = scan_content(text, "x.py")
    aws = next(x for x in f if x.secret_type == SecretType.AWS_ACCESS_KEY)
    assert raw[aws.id] == AKIA


# ---------------------------------------------------------------------------
# Gap 5: --write-baseline recorded only the displayed findings
# ---------------------------------------------------------------------------

def test_baseline_accepts_findings_below_the_display_level(tmp_path):
    write(tmp_path, "a.py", f'STRIPE = "{STRIPE}"\ndb_password = "xK9#mP2$vL8qR4"\n')
    base = tmp_path / "b.json"
    r = runner.invoke(app, ["scan", str(tmp_path), "--no-blast-radius", "--write-baseline", str(base)])
    assert r.exit_code == 0
    assert base.read_text(encoding="utf-8").count('"id"') >= 2          # the HIGH+ one AND the MEDIUM one
    r = runner.invoke(app, ["scan", str(tmp_path), "--no-blast-radius", "--baseline", str(base),
                            "--fail-on", "INFO"])
    assert r.exit_code == 0, r.output


# ---------------------------------------------------------------------------
# Gap 6: Slack webhook check is a POST: opt-in, and only "no_text" means live
# ---------------------------------------------------------------------------

def _hook():
    url = "https://hooks.slack.com/services/" + "T0123ABCD/B0123ABCD/" + "aB3dE5fG7hJ9kL1mN3pQ5rS7"
    f, raw = scan_content(f"HOOK={url}\n", "x.env")
    assert [x.secret_type for x in f] == [SecretType.SLACK_WEBHOOK]
    return f[0], raw


def test_slack_webhook_is_not_contacted_by_default():
    finding, raw = _hook()
    assert not br.needs_network(finding)
    with patch("httpx.post", side_effect=AssertionError("must not POST")):
        out = br.run_blast_radius(finding, raw[finding.id])
    assert out.blast_radius.is_active is None and "unverified" in out.tags
    assert "--verify-slack-webhooks" in out.blast_radius.risk_summary


def test_slack_webhook_is_checked_when_opted_in():
    finding, raw = _hook()
    br.configure_verification(slack_webhooks=True)
    assert br.needs_network(finding)
    resp = MagicMock(status_code=400, text="no_text")
    with patch("aysal_scan.blast_radius.slack_webhook.httpx.post", return_value=resp) as post:
        out = br.run_blast_radius(finding, raw[finding.id])
    post.assert_called_once()
    assert out.blast_radius.is_active is True and "verified-active" in out.tags


def test_slack_webhook_http_400_without_no_text_is_not_active():
    hook = "https://hooks.slack.com/services/T0/B0/xyz"
    resp = MagicMock(status_code=400, text="invalid_payload")
    with patch("aysal_scan.blast_radius.slack_webhook.httpx.post", return_value=resp):
        r = SlackWebhookChecker().check(hook)
    assert r.is_active is None and "HTTP 400" in r.check_error


def test_slack_webhook_flag_and_environment_variable_exist():
    out = re.sub(r"\x1b\[[0-9;]*m", "", runner.invoke(app, ["scan", "--help"]).output)   # drop color codes
    assert "--verify-slack-webhooks" in out


def test_cli_switches_the_opt_in_on(tmp_path):
    write(tmp_path, "a.env", "HOOK=https://hooks.slack.com/services/" + "T0123ABCD/B0123ABCD/"
          + "aB3dE5fG7hJ9kL1mN3pQ5rS7\n")
    resp = MagicMock(status_code=404, text="no_service")
    with patch("aysal_scan.blast_radius.slack_webhook.httpx.post", return_value=resp) as post:
        runner.invoke(app, ["scan", str(tmp_path), "--verify-slack-webhooks", "--min-severity", "INFO"])
        assert post.call_count == 1
        post.reset_mock()
        runner.invoke(app, ["scan", str(tmp_path), "--min-severity", "INFO"])
        assert post.call_count == 0


# ---------------------------------------------------------------------------
# Gap 7: AWS admin detection by policy NAME only
# ---------------------------------------------------------------------------

ALLOW_ALL = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}


@pytest.mark.parametrize("doc,expected", [
    (ALLOW_ALL, "admin"),
    ({"Statement": {"Effect": "Allow", "Action": ["*"], "Resource": ["*"]}}, "admin"),
    ({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*", "Condition": {"Bool": {"x": "1"}}}]}, "write"),
    ({"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}, "write"),
    ({"Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}]}, "write"),
    ({"Statement": [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}]}, "write"),
    ({"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}, None),
    ({"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}, None),
    ({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::b/*"}]}, None),
    ("garbage", None), ({}, None), ({"Statement": "x"}, None), (None, None),
])
def test_policy_privilege(doc, expected):
    assert policy_privilege(doc) == expected


def _aws_iam(**kw):
    iam = MagicMock()
    iam.list_attached_user_policies.return_value = {"AttachedPolicies": kw.get("attached", [])}
    iam.list_user_policies.return_value = {"PolicyNames": kw.get("inline", [])}
    iam.list_groups_for_user.return_value = {"Groups": kw.get("groups", [])}
    iam.list_attached_group_policies.return_value = {"AttachedPolicies": kw.get("group_attached", [])}
    iam.list_group_policies.return_value = {"PolicyNames": kw.get("group_inline", [])}
    iam.get_policy.return_value = {"Policy": {"DefaultVersionId": "v1"}}
    iam.get_policy_version.return_value = {"PolicyVersion": {"Document": kw.get("doc", ALLOW_ALL)}}
    iam.get_user_policy.return_value = {"PolicyDocument": kw.get("doc", ALLOW_ALL)}
    iam.get_group_policy.return_value = {"PolicyDocument": kw.get("doc", ALLOW_ALL)}
    return iam


def _run_aws(iam):
    sts = MagicMock()
    sts.get_caller_identity.return_value = {"Account": "123456789012",
                                            "Arn": "arn:aws:iam::123456789012:user/deploy-bot"}
    with patch("boto3.Session") as session_cls:
        session_cls.return_value.client.side_effect = lambda name, **kw: sts if name == "sts" else iam
        return AWSChecker().check(f"{AKIA}:{secret40()}")


def test_customer_managed_policy_that_allows_everything_is_admin():
    iam = _aws_iam(attached=[{"PolicyName": "ops-team", "PolicyArn": "arn:aws:iam::123456789012:policy/ops-team"}])
    r = _run_aws(iam)
    assert r.privilege == "admin"
    assert any("allows every action" in p for p in r.permissions)
    assert "ALL AWS services" in r.resources


def test_inline_user_policy_that_allows_everything_is_admin():
    assert _run_aws(_aws_iam(inline=["root-ish"])).privilege == "admin"


def test_group_inline_policy_that_allows_everything_is_admin():
    iam = _aws_iam(groups=[{"GroupName": "ops"}], group_inline=["all"])
    assert _run_aws(iam).privilege == "admin"


def test_group_attached_customer_policy_is_read_too():
    iam = _aws_iam(groups=[{"GroupName": "ops"}],
                   group_attached=[{"PolicyName": "p", "PolicyArn": "arn:aws:iam::1:policy/p"}])
    assert _run_aws(iam).privilege == "admin"


def test_harmless_customer_policy_is_not_admin():
    doc = {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}
    iam = _aws_iam(attached=[{"PolicyName": "ro", "PolicyArn": "arn:aws:iam::1:policy/ro"}], doc=doc)
    assert _run_aws(iam).privilege is None


def test_aws_managed_policies_are_judged_by_name_without_extra_calls():
    iam = _aws_iam(attached=[{"PolicyName": "ReadOnlyAccess", "PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}])
    r = _run_aws(iam)
    iam.get_policy.assert_not_called()
    assert r.privilege is None


def test_unreadable_policy_document_marks_the_list_incomplete():
    iam = _aws_iam(attached=[{"PolicyName": "ops", "PolicyArn": "arn:aws:iam::1:policy/ops"}])
    iam.get_policy.side_effect = Exception("AccessDenied")
    r = _run_aws(iam)
    assert any("incomplete" in p for p in r.permissions)
