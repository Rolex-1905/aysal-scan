"""1.1.0.dev9: certificates, public keys and package checksums are not secrets.

Found by scanning a real ``docker save`` of alpine: 2,700 INFO findings, every one a CA certificate
line, an apk public key or an apk package checksum. The fix switches off only the *entropy
fallback* for public material. These tests also pin the other direction: real secrets, named
rules and malformed "certificates" must keep being reported.
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import random
import re
import tarfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aysal_scan.cli import app
from aysal_scan.models import SecretType, Severity
from aysal_scan.reporter.terminal import _short_path
from aysal_scan.scanner.file_scanner import configure_ignore, scan_archive_ex, scan_content
from aysal_scan.scanner.patterns import register_custom_patterns

runner = CliRunner(env={"NO_COLOR": "1", "TERM": "dumb"})
RNG = random.Random(1905)                      # deterministic "random" key material
BEGIN, END = "-----BEGIN ", "-----END "


@pytest.fixture(autouse=True)
def _reset():
    configure_ignore(None, False)
    register_custom_patterns([])
    yield
    configure_ignore(None, False)
    register_custom_patterns([])


def wrap(raw: bytes, width: int = 64) -> str:
    b = base64.b64encode(raw).decode()
    return "\n".join(b[i:i + width] for i in range(0, len(b), width))


def pem(kind: str, raw: bytes) -> str:
    return f"{BEGIN}{kind}-----\n{wrap(raw)}\n{END}{kind}-----\n"


def apk_sum() -> str:
    """An apk digest as written in /lib/apk/db: ``Q1`` + base64(sha1)."""
    return "Q1" + base64.b64encode(RNG.randbytes(20)).decode()


def der(n: int = 300, lead: bytes = b"\x30\x82\x01\x22") -> bytes:
    return lead + RNG.randbytes(n)


def found(text: str, name: str = "x.txt"):
    return [(f.secret_type, f.severity) for f in scan_content(text, name)[0]]


# --- certificates and public keys ------------------------------------------

@pytest.mark.parametrize("kind", ["CERTIFICATE", "PUBLIC KEY", "RSA PUBLIC KEY", "TRUSTED CERTIFICATE",
                                  "CERTIFICATE REQUEST", "X509 CRL"])
def test_public_pem_blocks_produce_no_findings(kind):
    assert found(pem(kind, der()), "x.pem") == []


def test_a_ca_bundle_with_many_certificates_is_silent():
    bundle = "# Issuer: CN=Example Root\n" + "".join(pem("CERTIFICATE", der(900)) for _ in range(12))
    assert found(bundle, "ca-certificates.crt") == []


@pytest.mark.parametrize("kind", ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"])
def test_private_keys_are_still_critical(kind):
    assert (SecretType.PRIVATE_KEY, Severity.CRITICAL) in found(pem(kind, der()), "id_key")


def test_a_private_key_next_to_a_certificate_is_still_found():
    both = pem("CERTIFICATE", der()) + pem("PRIVATE KEY", der())
    assert [t for t, _ in found(both, "bundle.pem")] == [SecretType.PRIVATE_KEY]


def test_a_named_rule_hidden_inside_a_certificate_block_is_still_found():
    aws = "AKIA" + "QWERTYUIOPASDFGH"
    lines = wrap(der()).split("\n")
    lines.insert(2, aws)
    text = f"{BEGIN}CERTIFICATE-----\n" + "\n".join(lines) + f"\n{END}CERTIFICATE-----\n"
    assert SecretType.AWS_ACCESS_KEY in {t for t, _ in found(text, "x.pem")}


def test_an_unterminated_certificate_block_is_not_trusted():
    assert found(f"{BEGIN}CERTIFICATE-----\n" + wrap(der(2000)) + "\n", "x.pem") != []


def test_a_block_whose_body_is_not_der_shaped_is_not_trusted():
    # a real certificate or public key always starts with an ASN.1 SEQUENCE (0x30)
    assert found(pem("CERTIFICATE", der(2000, lead=b"\x99\x82\x01\x22")), "x.pem") != []


def test_a_block_with_a_non_base64_line_inside_is_not_trusted():
    body = wrap(der(2000)).split("\n")
    body.insert(3, "password = hunter2 and some prose")
    text = f"{BEGIN}CERTIFICATE-----\n" + "\n".join(body) + f"\n{END}CERTIFICATE-----\n"
    assert found(text, "x.pem") != []


# --- checksums and ssh public keys -----------------------------------------

def test_sri_hashes_are_not_secrets():
    for algo, n in (("sha512", 64), ("sha384", 48), ("sha256", 32)):
        assert found(f"integrity {algo}-" + base64.b64encode(RNG.randbytes(n)).decode() + "\n") == []


# real lines copied from alpine's /lib/apk/db/installed (public package digests)
REAL_APK_LINES = (
    "C:Q1qKcZ+j23xssAXmgQhkOO8dHnbWw=",
    "Z:Q1vfk1apUWI4yLJGhhNRd0kJixfvY=",
    "Z:Q1WUbh6TBYNVK7e4Y+uUvLs/7viqk=",
    "Z:Q1OFZt+ZMp7j0Gny0rqSKuWJyqYmA=",
)


def test_real_apk_db_lines_are_not_secrets():
    assert found("\n".join(REAL_APK_LINES) + "\n", "/tmp/img.tar!layer1!/lib/apk/db/installed") == []


def test_apk_package_and_file_digests_and_triggers_are_not_secrets():
    db = f"C:{apk_sum()}\nP:busybox\nZ:{apk_sum()}\n"
    assert found(db, "lib/apk/db/installed") == []
    triggers = f"{apk_sum()} /bin /usr/bin /sbin\n"
    assert found(triggers, "/tmp/img.tar!layer1!/lib/apk/db/triggers") == []


def test_the_same_digest_shape_in_other_places_is_still_reported():
    token = REAL_APK_LINES[1][2:]                  # a digest the entropy check is known to flag
    assert found(f"{token} /bin /usr/bin\n", "notes/triggers.txt") != []       # triggers format only counts under apk/db
    assert found(f"password {token}\n", "notes.txt") != []
    assert found(f"x:{token}\n", "notes.txt") != []


def test_a_credential_appended_to_a_digest_line_is_still_found():
    secret = base64.b64encode(RNG.randbytes(30)).decode()
    assert found(f"Z:{REAL_APK_LINES[1][2:]} {secret}\n", "lib/apk/db/installed") != []


def test_go_sum_and_wheel_record_digest_lines_are_not_secrets():
    h1 = base64.b64encode(RNG.randbytes(32)).decode()
    assert found(f"github.com/pkg/errors v0.9.1 h1:{h1}\ngithub.com/pkg/errors v0.9.1/go.mod h1:{h1}\n", "go.sum") == []
    sha = base64.urlsafe_b64encode(RNG.randbytes(32)).decode().rstrip("=")
    assert found(f"pkg/__init__.py,sha256={sha},123\npkg/core.py,sha256={sha},4567\n",
                 "pkg-1.0.dist-info/RECORD") == []


def test_ssh_public_keys_are_not_secrets():
    key = "AAAAC3NzaC1lZDI1NTE5AAAAI" + base64.b64encode(RNG.randbytes(24)).decode().rstrip("=")
    assert found(f"ssh-ed25519 {key} me@host\n", "authorized_keys") == []
    assert found(f'command="/bin/true" ssh-rsa AAAAB3NzaC1yc2E{key} dev\n', "authorized_keys") == []


def test_a_secret_on_the_same_line_as_an_ssh_public_key_is_still_found():
    key = "AAAAC3NzaC1lZDI1NTE5AAAAI" + base64.b64encode(RNG.randbytes(24)).decode().rstrip("=")
    secret = base64.b64encode(RNG.randbytes(30)).decode()
    assert found(f"ssh-ed25519 {key} me@host token={secret}\n", "authorized_keys") != []


# --- end to end: an image shaped like the real alpine test -----------------

def _tar_bytes(files: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def docker_save(path: Path, files: dict, env: list[str]) -> Path:
    layer = gzip.compress(_tar_bytes(files))
    config = json.dumps({"config": {"Env": env}, "rootfs": {"type": "layers"}}).encode()
    h = lambda b: hashlib.sha256(b).hexdigest()                    # noqa: E731
    manifest = json.dumps([{"Config": f"blobs/sha256/{h(config)}", "RepoTags": ["img:latest"],
                            "Layers": [f"blobs/sha256/{h(layer)}"]}]).encode()
    path.write_bytes(_tar_bytes({f"blobs/sha256/{h(config)}": config, f"blobs/sha256/{h(layer)}": layer,
                                 "manifest.json": manifest}))
    return path


STRIPE = "sk_live_" + "a1B2c3D4" * 3


def alpine_like_image(tmp_path: Path, extra: dict | None = None) -> Path:
    pubkey = pem("PUBLIC KEY", der(294)).encode()
    apk_db = "".join(
        f"C:{apk_sum()}\nP:pkg{i}\nV:1.0\nF:usr/lib\nR:file{i}.so\nZ:{apk_sum()}\n\n" for i in range(40)
    ).encode()
    apk_triggers = "".join(f"{apk_sum()} /lib /usr/lib /usr/share/dir{i}\n" for i in range(5)).encode()
    files = {
        "etc/ssl/certs/ca-certificates.crt": "".join(pem("CERTIFICATE", der(1100)) for _ in range(25)).encode(),
        "etc/apk/keys/alpine-devel@lists.example.org-4a6a0840.rsa.pub": pubkey,
        "usr/share/apk/keys/alpine-devel@lists.example.org-4a6a0840.rsa.pub": pubkey,   # same key, 2 dirs
        "lib/apk/db/installed": apk_db,
        "lib/apk/db/triggers": apk_triggers,
        "app/.env": f"STRIPE={STRIPE}\n".encode(),
        **(extra or {}),
    }
    return docker_save(tmp_path / "leaktest.tar", files, env=["API_TOKEN=aB3dE5gH7jK9mN1pQ3rS5tU7vW9"])


def test_image_scan_reports_only_real_findings_even_at_info_level(tmp_path):
    img = alpine_like_image(tmp_path, {"app/id_rsa": pem("RSA PRIVATE KEY", der(1200)).encode()})
    findings = scan_archive_ex(img)[0]
    by_type = {f.secret_type for f in findings}
    assert SecretType.STRIPE_SECRET in by_type and SecretType.PRIVATE_KEY in by_type
    assert not [f for f in findings if f.secret_type == SecretType.HIGH_ENTROPY], \
        [f.file_path for f in findings if f.secret_type == SecretType.HIGH_ENTROPY][:5]
    assert any(f.file_path.endswith("!config") for f in findings)       # ENV token still caught


def test_cli_info_level_image_scan_stays_small(tmp_path):
    img = alpine_like_image(tmp_path)
    out = runner.invoke(app, ["scan", str(img), "--no-blast-radius", "--min-severity", "INFO"])
    assert out.exit_code == 1 and "Stripe" in out.output
    assert out.output.count("High Entropy String") == 0


def test_hidden_findings_are_broken_down_by_severity(tmp_path):
    noise = base64.b64encode(RNG.randbytes(33)).decode()                 # a genuine INFO-level token
    img = alpine_like_image(tmp_path, {"app/notes.txt": f"misc {noise}\n".encode()})
    out = runner.invoke(app, ["scan", str(img), "--no-blast-radius"])
    flat = " ".join(out.output.split())
    assert "Hidden by --min-severity" in flat and "1 medium" in flat and "1 info" in flat
    assert "rerun with --min-severity MEDIUM" in flat


# --- paths in the report ----------------------------------------------------

def test_short_path_keeps_the_image_layer_marker():
    p = "/tmp/leaktest.tar!layer1!/usr/share/apk/keys/alpine-devel@lists.alpinelinux.org-4a6a0840.rsa.pub"
    short = _short_path(p)
    assert short.startswith("leaktest.tar!layer1!") and short.endswith("4a6a0840.rsa.pub") and len(short) <= 60
    assert _short_path("/tmp/leaktest.tar!layer2!/app/.env") == "/tmp/leaktest.tar!layer2!/app/.env"


def test_two_locations_that_shorten_identically_are_shown_in_full(tmp_path):
    key = pem("RSA PRIVATE KEY", der(1200)).encode()                    # same secret, two directories
    name = "alpine-devel@lists.alpinelinux.org-4a6a0840.rsa.key"
    img = alpine_like_image(tmp_path, {f"usr/share/apk/keys/{name}": key, f"etc/apk/keys/{name}": key})
    out = runner.invoke(app, ["scan", str(img), "--no-blast-radius"])
    flat = re.sub(r"[│\s]", "", out.output)                             # undo panel wrapping
    assert out.exit_code == 1 and "Alsoin" in flat
    assert "usr/share/apk/keys" in flat and "etc/apk/keys" in flat     # a reader can tell them apart
    assert "!…" not in flat.split("Alsoin")[0].split("PrivateKey")[-1]  # primary is not elided either
