"""Declarative read-only verifiers for additional services.

Each checker only states WHERE to call, HOW to authenticate and HOW to read the answer; the shared
``BaseChecker.classify_status`` decides active / revoked / unverified, so a 403, 429 or 5xx is never
reported as an active credential. All requests are single GETs to the provider's own API host.
None of these has been exercised against the live API by the maintainers: see
``scripts/live_verify.py`` to check one with your own throwaway credential.
"""
from __future__ import annotations

import re
from typing import Any, Optional

import httpx

from aysal_scan.blast_radius.base import BaseChecker
from aysal_scan.models import BlastRadiusResult, SecretType


class ServiceChecker(BaseChecker):
    URL = ""
    PRIVILEGE: Optional[str] = "write"
    RISK = "Anyone holding it can use the service as its owner."
    INACTIVE: tuple[int, ...] = (401,)

    # ---- override points -------------------------------------------------
    def url(self, secret: str) -> Optional[str]:
        return self.URL

    def headers(self, secret: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {secret}"}

    def auth(self, secret: str) -> Optional[tuple[str, str]]:
        return None

    def describe(self, data: Any) -> dict:
        """Return any of: account (str), permissions (list), resources (list), privilege (str|None)."""
        return {}

    # ---- shared logic ----------------------------------------------------
    def check(self, secret_value: str) -> BlastRadiusResult:
        try:
            url = self.url(secret_value)
            if url is None:
                return BlastRadiusResult(
                    is_active=None, check_performed=False,
                    risk_summary=f"Could not build a safe {self.provider_name} request for this value. Verify manually.",
                )
            resp = httpx.get(url, headers=self.headers(secret_value), auth=self.auth(secret_value),
                             timeout=self.TIMEOUT)
            early = self.classify_status(self.status_of(resp), inactive=self.INACTIVE)
            if early is not None:
                return early
            try:
                data: Any = resp.json()
            except Exception:
                data = {}
            info = self.describe(data)
            account = info.get("account") or ""
            return BlastRadiusResult(
                is_active=True, check_performed=True,
                account_info=f"{self.provider_name}: {account}" if account else None,
                permissions=list(info.get("permissions", [])),
                resources=list(info.get("resources", [])),
                risk_summary=f"ACTIVE {self.provider_name} credential"
                             f"{' for ' + account if account else ''}. {self.RISK}",
                privilege=info.get("privilege", self.PRIVILEGE),
            )
        except Exception as exc:
            return BlastRadiusResult(
                is_active=None, check_performed=True, check_error=str(exc),
                risk_summary=f"Could not verify this {self.provider_name} credential. Treat it as active.",
                remediation=f"Manually verify and revoke it at {self.provider_name}.",
            )


def _get(d: Any, *path: str) -> Any:
    for key in path:
        if not isinstance(d, dict):
            return None
        d = d.get(key)
    return d


class GroqChecker(ServiceChecker):
    PROVIDER = "Groq"
    URL = "https://api.groq.com/openai/v1/models"
    RISK = "It can make API calls billed to the owner's account."

    def describe(self, data):
        models = data.get("data", []) if isinstance(data, dict) else []
        return {"resources": [m["id"] for m in models[:5] if isinstance(m, dict) and "id" in m]}


class OpenRouterChecker(ServiceChecker):
    PROVIDER = "OpenRouter"
    URL = "https://openrouter.ai/api/v1/auth/key"
    RISK = "It can spend the owner's OpenRouter credits."

    def describe(self, data):
        return {"account": str(_get(data, "data", "label") or "")}


class ReplicateChecker(ServiceChecker):
    PROVIDER = "Replicate"
    URL = "https://api.replicate.com/v1/account"
    RISK = "It can run models billed to the owner's account."

    def describe(self, data):
        return {"account": str(_get(data, "username") or "")}


class MailgunChecker(ServiceChecker):
    PROVIDER = "Mailgun"
    URL = "https://api.mailgun.net/v3/domains?limit=1"
    RISK = "It can send email from the account's domains (phishing risk)."

    def headers(self, secret):
        return {}

    def auth(self, secret):
        return ("api", secret)

    def describe(self, data):
        items = data.get("items", []) if isinstance(data, dict) else []
        return {"resources": [str(i.get("name")) for i in items[:5] if isinstance(i, dict) and i.get("name")]}


class MailchimpChecker(ServiceChecker):
    PROVIDER = "Mailchimp"
    RISK = "It can read audiences and send campaigns as the account."
    _KEY = re.compile(r"[0-9a-f]{32}-(us[0-9]{1,2})")

    def url(self, secret):
        m = self._KEY.fullmatch(secret)
        # The data-centre in the key becomes part of the host name, so it must match strictly.
        return f"https://{m.group(1)}.api.mailchimp.com/3.0/ping" if m else None

    def headers(self, secret):
        return {}

    def auth(self, secret):
        return ("anystring", secret)


class AsanaChecker(ServiceChecker):
    PROVIDER = "Asana"
    URL = "https://app.asana.com/api/1.0/users/me"
    RISK = "It can read and change everything the user can in Asana."

    def describe(self, data):
        name, email = _get(data, "data", "name"), _get(data, "data", "email")
        return {"account": " ".join(str(x) for x in (name, f"<{email}>" if email else "") if x)}


class CircleCIChecker(ServiceChecker):
    PROVIDER = "CircleCI"
    URL = "https://circleci.com/api/v2/me"
    RISK = "It can read and trigger pipelines the user can access, and CircleCI projects hold secrets."

    def headers(self, secret):
        return {"Circle-Token": secret}

    def describe(self, data):
        return {"account": str(_get(data, "login") or "")}


class PulumiChecker(ServiceChecker):
    PROVIDER = "Pulumi"
    URL = "https://api.pulumi.com/api/user"
    RISK = "It can read and change the user's infrastructure stacks and state."

    def headers(self, secret):
        return {"Authorization": f"token {secret}", "Accept": "application/vnd.pulumi+8"}

    def describe(self, data):
        return {"account": str(_get(data, "githubLogin") or _get(data, "name") or "")}


class TerraformChecker(ServiceChecker):
    PROVIDER = "Terraform Cloud"
    URL = "https://app.terraform.io/api/v2/account/details"
    RISK = "It can read and change workspaces, state and variables (often cloud credentials)."

    def headers(self, secret):
        return {"Authorization": f"Bearer {secret}", "Content-Type": "application/vnd.api+json"}

    def describe(self, data):
        return {"account": str(_get(data, "data", "attributes", "username") or "")}


class DiscordChecker(ServiceChecker):
    PROVIDER = "Discord"
    URL = "https://discord.com/api/v10/users/@me"
    RISK = "It controls the bot: it can read and post in every server and channel the bot is in."

    def headers(self, secret):
        return {"Authorization": f"Bot {secret}"}

    def describe(self, data):
        return {"account": str(_get(data, "username") or "")}


class AirtableChecker(ServiceChecker):
    PROVIDER = "Airtable"
    URL = "https://api.airtable.com/v0/meta/whoami"
    RISK = "It can read (and possibly change) the bases it was granted."

    def describe(self, data):
        scopes = [s for s in (data.get("scopes", []) if isinstance(data, dict) else []) if isinstance(s, str)]
        privilege = "write" if any("write" in s for s in scopes) else ("read" if scopes else None)
        return {"permissions": scopes[:10], "privilege": privilege}


class SentryChecker(ServiceChecker):
    PROVIDER = "Sentry"
    URL = "https://sentry.io/api/0/organizations/"
    RISK = "It can read error data (often containing user data) and, with write scopes, change projects."

    def describe(self, data):
        orgs = [o.get("slug") for o in data if isinstance(o, dict) and o.get("slug")] if isinstance(data, list) else []
        return {"resources": [f"organization: {o}" for o in orgs[:5]], "privilege": None}


SERVICE_CHECKERS: dict[SecretType, ServiceChecker] = {
    SecretType.GROQ_KEY: GroqChecker(),
    SecretType.OPENROUTER_KEY: OpenRouterChecker(),
    SecretType.REPLICATE_TOKEN: ReplicateChecker(),
    SecretType.MAILGUN_KEY: MailgunChecker(),
    SecretType.MAILCHIMP_KEY: MailchimpChecker(),
    SecretType.ASANA_TOKEN: AsanaChecker(),
    SecretType.CIRCLECI_TOKEN: CircleCIChecker(),
    SecretType.PULUMI_TOKEN: PulumiChecker(),
    SecretType.TERRAFORM_TOKEN: TerraformChecker(),
    SecretType.DISCORD_BOT: DiscordChecker(),
    SecretType.AIRTABLE_TOKEN: AirtableChecker(),
    SecretType.SENTRY_TOKEN: SentryChecker(),
}
