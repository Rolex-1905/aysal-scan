"""An audit view of every network request verification can make.

Built by reading the real checker classes (not a hand-written table), so it cannot drift from the
code. ``aysal-scan verifiers`` prints it; a test enforces that every verifier that is on by default
uses only read requests.
"""
from __future__ import annotations

import inspect
import re
from typing import Any

from aysal_scan.blast_radius import _NETWORK_CHECKERS, _WEBHOOK_CHECKER
from aysal_scan.blast_radius.services import ServiceChecker
from aysal_scan.models import SecretType

_HTTP_CALL = re.compile(r"httpx\.(get|post|put|patch|delete|head)\(")
_URL = re.compile(r"https?://[^\s\"'{}\\)]+")
_BOTO_CALL = re.compile(r"\.((?:get|list|describe|simulate)_\w+)\(")
_SAFE_BOTO = re.compile(r"^(get|list|describe|simulate)_")

ENDPOINT_NOTES = {"SlackWebhookChecker": ["the webhook URL itself (hooks.slack.com/services/...)"]}

# POST requests that are read-only by the provider's own definition (an identity lookup).
READ_ONLY_POSTS = frozenset({"SlackChecker"})


def _describe(secret_type: SecretType, checker: Any, default_on: bool) -> dict:
    cls = type(checker)
    src = inspect.getsource(cls)
    boto = sorted(set(_BOTO_CALL.findall(src)))
    if issubclass(cls, ServiceChecker):
        methods = ["GET"]                       # ServiceChecker.check is a single httpx.get
    else:
        methods = sorted({m.upper() for m in _HTTP_CALL.findall(src)})
    if boto:
        methods = ["AWS API (boto3)"]
    endpoints = sorted(set(_URL.findall(src)))
    if boto:
        endpoints = ["sts.amazonaws.com: " + ", ".join(b for b in boto if b.startswith("get_caller")) or "sts",
                     "iam.amazonaws.com: " + ", ".join(b for b in boto if not b.startswith("get_caller"))]
    elif cls.__name__ in ENDPOINT_NOTES:
        endpoints = ENDPOINT_NOTES[cls.__name__]
    elif not endpoints:
        endpoints = ["(host is built from the credential itself; see the checker source)"]
    if boto:
        read_only = all(_SAFE_BOTO.match(b) for b in boto)
    else:
        read_only = set(methods) <= {"GET", "HEAD"} or cls.__name__ in READ_ONLY_POSTS
    return {
        "secret_type": secret_type.value,
        "checker": cls.__name__,
        "methods": methods,
        "endpoints": endpoints,
        "read_only": read_only,
        "default_on": default_on,
    }


def describe_verifiers() -> list[dict]:
    rows = [_describe(t, c, True) for t, c in _NETWORK_CHECKERS.items()]
    rows.append(_describe(SecretType.SLACK_WEBHOOK, _WEBHOOK_CHECKER, False))
    return rows
