"""Additional detectors and their read-only verifiers."""
from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from aysal_scan.blast_radius import NETWORK_SECRET_TYPES, run_blast_radius
from aysal_scan.blast_radius.services import SERVICE_CHECKERS, MailchimpChecker
from aysal_scan.models import SecretType, Severity
from aysal_scan.remediation import _REVOKE
from aysal_scan.scanner.file_scanner import scan_content

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import live_verify as lv  # noqa: E402

AL = "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jL5nP7rT9vX1zB3dF5hJ7kM9nP1qR3sT5vW7yZ9aB3dE5gH7jK9mN1pQ3sT5vW7y" * 4          # long enough for every format (max 400 characters)
HEX = "0123456789abcdef" * 4


def al(n):
    assert n <= len(AL), "test helper too short"
    return AL[:n]


SAMPLES = {
    SecretType.SENTRY_TOKEN: "sntrys_eyJ" + al(70),
    SecretType.NEWRELIC_KEY: "NRAK-" + "ABCDEFGHIJ1234567890KLMNOPQ",
    SecretType.MAILCHIMP_KEY: HEX[:32] + "-us21",
    SecretType.MAILGUN_KEY: "key-" + HEX[:32],
    SecretType.SQUARE_TOKEN: "sq0csp-" + al(43),
    SecretType.BRAINTREE_TOKEN: "access_token$production$" + "abcdefgh12345678" + "$" + HEX[:32],
    SecretType.ATLASSIAN_TOKEN: "ATATT3xFfGF0" + al(120),
    SecretType.CIRCLECI_TOKEN: "CCIPAT_" + al(22) + "_" + HEX[:40],
    SecretType.TERRAFORM_TOKEN: al(14) + ".atlasv1." + al(65),
    SecretType.PULUMI_TOKEN: "pul-" + HEX[:40],
    SecretType.GRAFANA_TOKEN: "glsa_" + al(32) + "_" + HEX[:8],
    SecretType.GROQ_KEY: "gsk_" + al(52),
    SecretType.REPLICATE_TOKEN: "r8_" + al(37),
    SecretType.OPENROUTER_KEY: "sk-or-v1-" + HEX,
    SecretType.PERPLEXITY_KEY: "pplx-" + al(48),
    SecretType.XAI_KEY: "xai-" + al(80),
    SecretType.LANGSMITH_KEY: "lsv2_pt_" + HEX[:32] + "_" + HEX[:10],
    SecretType.PINECONE_KEY: "pcsk_4xAbCd_" + al(50),
    SecretType.DISCORD_BOT: "M" + al(23) + "." + al(6) + "." + al(27),
    SecretType.DROPBOX_TOKEN: "sl." + al(140),
    SecretType.AIRTABLE_TOKEN: "pat" + al(14) + "." + HEX,
    SecretType.ASANA_TOKEN: "1/" + "1234567890123456" + ":" + al(32),
    SecretType.CONTENTFUL_TOKEN: "CFPAT-" + al(43),
}


def types(findings):
    return {f.secret_type for f in findings}


# ------------------------------------------------------------------ detection

@pytest.mark.parametrize("stype", list(SAMPLES), ids=lambda t: t.name)
def test_each_new_format_is_detected_with_its_own_type(stype):
    findings, _ = scan_content(f"SECRET_VALUE={SAMPLES[stype]}\n", "config.env")
    assert stype in types(findings), types(findings)
    hit = next(f for f in findings if f.secret_type == stype)
    assert hit.rule_id and hit.severity in (Severity.HIGH, Severity.CRITICAL)


def test_openrouter_key_is_not_mistaken_for_an_openai_key():
    assert SecretType.OPENAI_KEY not in types(scan_content("K=" + SAMPLES[SecretType.OPENROUTER_KEY], "x")[0])


def test_braintree_token_is_critical():
    f, _ = scan_content(SAMPLES[SecretType.BRAINTREE_TOKEN], "x.py")
    assert next(x for x in f if x.secret_type == SecretType.BRAINTREE_TOKEN).severity == Severity.CRITICAL


@pytest.mark.parametrize("text", [
    HEX[:32] + "-eu",                                   # mailchimp without a datacentre
    HEX[:32] + "-us21x",                                # trailing junk
    "gsk_" + al(51), "r8_" + al(36), "NRAK-" + "ABC123",
    "sntrys_short", "pul-" + HEX[:39], "pplx-" + al(47),
    "1/2026-11-16", "2026/11/16:" + al(32),             # date-like strings (asana look-alikes)
    "10.0.19045.5247", "3f2b8c1e-9a4d-4e7f-b6a1-0c5d2e8f7a93", HEX[:40],
    "M" + al(10) + "." + al(6) + "." + al(10),          # discord-shaped but too short
    "sl.example.com/path/to/resource/that/is/long" + al(10),
    "key-" + HEX[:31],
])
def test_lookalikes_are_not_reported_as_new_provider_types(text):
    found = types(scan_content(f"x = {text}\n", "a.py")[0]) & set(SAMPLES)
    assert found == set(), found


def test_embedded_inside_a_longer_word_is_not_matched():
    assert SecretType.GROQ_KEY not in types(scan_content("xgsk_" + al(52), "x")[0])


# ------------------------------------------------------------------ verifiers

def resp(status=200, body=None):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = body if body is not None else {}
    r.headers = {}
    r.text = ""
    return r


MAILCHIMP_KEY = HEX[:32] + "-us21"

CASES = {
    # type: (secret, body, expected text in account/resources/permissions, url fragment)
    SecretType.GROQ_KEY: ("gsk_" + al(52), {"data": [{"id": "llama-3"}]}, "llama-3", "api.groq.com"),
    SecretType.OPENROUTER_KEY: ("sk-or-v1-" + HEX, {"data": {"label": "my-key"}}, "my-key", "openrouter.ai"),
    SecretType.REPLICATE_TOKEN: ("r8_" + al(37), {"username": "alice"}, "alice", "api.replicate.com"),
    SecretType.MAILGUN_KEY: ("key-" + HEX[:32], {"items": [{"name": "mg.example.com"}]}, "mg.example.com", "api.mailgun.net"),
    SecretType.MAILCHIMP_KEY: (MAILCHIMP_KEY, {"health_status": "ok"}, None, "us21.api.mailchimp.com"),
    SecretType.ASANA_TOKEN: ("1/1234567890123456:" + al(32), {"data": {"name": "Bob", "email": "b@x.io"}}, "Bob", "app.asana.com"),
    SecretType.CIRCLECI_TOKEN: ("CCIPAT_" + al(22) + "_" + HEX[:40], {"login": "carol"}, "carol", "circleci.com"),
    SecretType.PULUMI_TOKEN: ("pul-" + HEX[:40], {"githubLogin": "dave"}, "dave", "api.pulumi.com"),
    SecretType.TERRAFORM_TOKEN: (al(14) + ".atlasv1." + al(65), {"data": {"attributes": {"username": "erin"}}}, "erin", "app.terraform.io"),
    SecretType.DISCORD_BOT: ("M" + al(23) + "." + al(6) + "." + al(27), {"username": "botty"}, "botty", "discord.com"),
    SecretType.AIRTABLE_TOKEN: ("pat" + al(14) + "." + HEX, {"scopes": ["data.records:read"]}, "data.records:read", "api.airtable.com"),
    SecretType.SENTRY_TOKEN: ("sntrys_eyJ" + al(70), [{"slug": "acme"}], "acme", "sentry.io"),
}
IDS = [t.name for t in CASES]


def call(stype, status=200, body=None):
    secret = CASES[stype][0]
    seen = {}

    def fake_get(url, **kw):
        seen.update(url=url, **kw)
        return resp(status, body if body is not None else CASES[stype][1])

    with patch("httpx.get", side_effect=fake_get):
        result = SERVICE_CHECKERS[stype].check(secret)
    return result, seen, secret


def test_every_service_checker_has_a_case_and_is_registered_for_network_use():
    assert set(CASES) == set(SERVICE_CHECKERS)
    assert set(CASES) <= NETWORK_SECRET_TYPES


@pytest.mark.parametrize("stype", list(CASES), ids=IDS)
def test_active_credential_is_parsed_and_requested_from_the_right_host(stype):
    result, seen, secret = call(stype)
    assert result.is_active is True and result.check_performed is True
    expected_text, host = CASES[stype][2], CASES[stype][3]
    assert host in seen["url"] and seen["url"].startswith("https://")
    if expected_text:
        blob = " ".join([result.account_info or "", *result.resources, *result.permissions])
        assert expected_text in blob
    assert secret not in (result.risk_summary + (result.account_info or ""))   # never echoed back


@pytest.mark.parametrize("stype", list(CASES), ids=IDS)
def test_rejected_credential_is_inactive(stype):
    assert call(stype, 401)[0].is_active is False


@pytest.mark.parametrize("status", [403, 404, 429, 500, 503])
@pytest.mark.parametrize("stype", list(CASES), ids=IDS)
def test_errors_are_unverified_never_active(stype, status):
    result = call(stype, status)[0]
    assert result.is_active is None and f"HTTP {status}" in result.check_error


@pytest.mark.parametrize("stype", list(CASES), ids=IDS)
def test_network_failure_and_non_json_bodies_degrade_gracefully(stype):
    with patch("httpx.get", side_effect=RuntimeError("boom")):
        r = SERVICE_CHECKERS[stype].check(CASES[stype][0])
    assert r.is_active is None and "boom" in r.check_error
    bad = MagicMock(status_code=200, headers={}, text="<html>")
    bad.json.side_effect = ValueError("not json")
    with patch("httpx.get", return_value=bad):
        assert SERVICE_CHECKERS[stype].check(CASES[stype][0]).is_active is True


def test_authentication_styles_are_correct():
    _, seen, secret = call(SecretType.GROQ_KEY)
    assert seen["headers"] == {"Authorization": f"Bearer {secret}"}
    _, seen, secret = call(SecretType.CIRCLECI_TOKEN)
    assert seen["headers"] == {"Circle-Token": secret}
    _, seen, secret = call(SecretType.PULUMI_TOKEN)
    assert seen["headers"]["Authorization"] == f"token {secret}"
    _, seen, secret = call(SecretType.DISCORD_BOT)
    assert seen["headers"]["Authorization"] == f"Bot {secret}"
    _, seen, secret = call(SecretType.MAILGUN_KEY)
    assert seen["auth"] == ("api", secret) and not seen["headers"]
    _, seen, secret = call(SecretType.MAILCHIMP_KEY)
    assert seen["auth"] == ("anystring", secret)
    _, seen, _ = call(SecretType.TERRAFORM_TOKEN)
    assert seen["headers"]["Content-Type"] == "application/vnd.api+json"


def test_airtable_scopes_map_to_privilege():
    assert call(SecretType.AIRTABLE_TOKEN, body={"scopes": ["data.records:read"]})[0].privilege == "read"
    assert call(SecretType.AIRTABLE_TOKEN, body={"scopes": ["data.records:read", "data.records:write"]})[0].privilege == "write"
    assert call(SecretType.AIRTABLE_TOKEN, body={"scopes": []})[0].privilege is None


@pytest.mark.parametrize("key", [
    HEX[:32] + "-us1.evil.example", HEX[:32] + "-evil", HEX[:32] + "-us21/../x", "x" * 32 + "-us21", HEX[:32],
])
def test_mailchimp_never_builds_a_request_from_a_malformed_key(key):
    with patch("httpx.get", side_effect=AssertionError("must not be called")):
        r = MailchimpChecker().check(key)
    assert r.is_active is None and r.check_performed is False


# ------------------------------------------------------------------ end to end & registry

def test_scan_to_verdict_for_a_groq_key():
    secret = "gsk_" + al(52)
    findings, raw = scan_content(f"GROQ_API_KEY={secret}\n", "x.env")
    f = next(x for x in findings if x.secret_type == SecretType.GROQ_KEY)
    with patch("httpx.get", return_value=resp(200, {"data": [{"id": "m"}]})) as g:
        out = run_blast_radius(f, raw[f.id])
    assert g.call_args.args[0].startswith("https://api.groq.com/")
    assert out.blast_radius.is_active is True and "verified-active" in out.tags and out.severity == Severity.HIGH
    assert "Groq" in out.blast_radius.remediation


def test_revoked_key_drops_to_low_for_a_new_provider():
    secret = "r8_" + al(37)
    findings, raw = scan_content(f"T={secret}\n", "x.env")
    f = next(x for x in findings if x.secret_type == SecretType.REPLICATE_TOKEN)
    with patch("httpx.get", return_value=resp(401)):
        assert run_blast_radius(f, raw[f.id]).severity == Severity.LOW


def test_types_without_a_verifier_get_provider_specific_guidance():
    f, raw = scan_content("K=" + SAMPLES[SecretType.PERPLEXITY_KEY] + "\n", "x.env")
    hit = next(x for x in f if x.secret_type == SecretType.PERPLEXITY_KEY)
    out = run_blast_radius(hit, raw[hit.id])
    assert out.blast_radius.is_active is None and "Perplexity" in out.blast_radius.remediation


def test_every_secret_type_has_specific_revoke_guidance():
    assert [t for t in SecretType if t not in _REVOKE] == []


def test_live_verify_knows_every_service_checker():
    classes = {type(c) for c in SERVICE_CHECKERS.values()}
    in_script = {v[1] for v in lv.PROVIDERS.values()}
    assert classes <= in_script
    assert all(v[0].startswith("AYSAL_LIVE_") for v in lv.PROVIDERS.values())
