"""Tests for the 1.1.0.dev6 features: archives, image tarballs, --since, verifier audit."""
from __future__ import annotations

import gzip
import re
import hashlib
import io
import json
import subprocess
import tarfile
import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aysal_scan.blast_radius.plan import READ_ONLY_POSTS, describe_verifiers
from aysal_scan.cli import app
from aysal_scan.models import SecretType, Severity
from aysal_scan.scanner.archives import ArchiveLimits, is_archive_name, is_image_tar
from aysal_scan.scanner.file_scanner import configure_ignore, scan_archive_ex, scan_directory_ex
from aysal_scan.scanner.git_utils import scan_commits_ex
from aysal_scan.scanner.patterns import PATTERNS, register_custom_patterns

runner = CliRunner(env={"NO_COLOR": "1", "TERM": "dumb"})   # plain text: CI terminals add color codes
STRIPE = "sk_live_" + "a1B2c3D4" * 3
ENV = f"STRIPE={STRIPE}\n".encode()


@pytest.fixture(autouse=True)
def _reset():
    configure_ignore(None, False)
    register_custom_patterns([])
    yield
    configure_ignore(None, False)
    register_custom_patterns([])


def _plain(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def types(findings):
    return {f.secret_type for f in findings}


def make_zip(path: Path, members: dict) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return path


def make_tar_bytes(members: dict, mode="w") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Archives
# ---------------------------------------------------------------------------

def test_secret_inside_a_zip_is_found_with_a_readable_location(tmp_path):
    z = make_zip(tmp_path / "bundle.zip", {"conf/.env": ENV, "readme.txt": b"hello"})
    f, raw, scanned, notes = scan_archive_ex(z)
    assert types(f) == {SecretType.STRIPE_SECRET} and scanned == 2 and notes == []
    assert f[0].file_path.endswith("bundle.zip!/conf/.env")
    assert raw[f[0].id] == STRIPE


@pytest.mark.parametrize("name", ["a.whl", "a.jar", "a.war"])
def test_zip_family_extensions(tmp_path, name):
    make_zip(tmp_path / name, {"app/.env": ENV})
    assert SecretType.STRIPE_SECRET in types(scan_archive_ex(tmp_path / name)[0])


@pytest.mark.parametrize("name,mode", [("a.tar", "w"), ("a.tar.gz", "w:gz"), ("a.tgz", "w:gz"),
                                         ("a.tar.bz2", "w:bz2"), ("a.tar.xz", "w:xz")])
def test_tar_family(tmp_path, name, mode):
    (tmp_path / name).write_bytes(make_tar_bytes({"etc/.env": ENV}, mode))
    assert SecretType.STRIPE_SECRET in types(scan_archive_ex(tmp_path / name)[0])


def test_nested_archive_is_opened_within_the_depth_limit(tmp_path):
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as zf:
        zf.writestr("deep/.env", ENV)
    z = make_zip(tmp_path / "outer.zip", {"lib/inner.zip": inner.getvalue()})
    f, _, _, notes = scan_archive_ex(z)
    assert SecretType.STRIPE_SECRET in types(f) and f[0].file_path.endswith("outer.zip!/lib/inner.zip!/deep/.env")


def test_archives_nested_too_deep_are_reported_not_followed(tmp_path):
    data = ENV
    name = "x.txt"
    for i in range(4):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(name if i == 0 else f"l{i}.zip", data)
        data, name = buf.getvalue(), f"l{i + 1}.zip"
    (tmp_path / "deep.zip").write_bytes(data)
    f, _, _, notes = scan_archive_ex(tmp_path / "deep.zip")
    assert f == [] and any("depth limit" in n for n in notes)


def test_decompression_bomb_member_is_skipped_not_read(tmp_path):
    z = make_zip(tmp_path / "bomb.zip", {"big.txt": b"A" * (30 * 1024 * 1024), "ok/.env": ENV})
    assert z.stat().st_size < 200_000                       # 30 MB of text in a tiny file
    f, _, _, notes = scan_archive_ex(z)
    assert SecretType.STRIPE_SECRET in types(f)
    assert any("larger than the size limit" in n for n in notes)


def test_total_byte_and_member_limits_stop_the_read(tmp_path):
    z = make_zip(tmp_path / "many.zip", {f"f{i}.txt": b"x" * 1000 for i in range(50)})
    _, _, scanned, notes = scan_archive_ex(z, ArchiveLimits(max_members=10))
    assert scanned == 10 and any("stopped reading" in n for n in notes)
    _, _, scanned, notes = scan_archive_ex(z, ArchiveLimits(max_total_bytes=5000))
    assert scanned <= 6 and any("stopped reading" in n for n in notes)


def test_corrupt_archives_never_raise(tmp_path):
    (tmp_path / "bad.zip").write_bytes(b"PK\x03\x04 this is not a zip")
    (tmp_path / "bad.tar.gz").write_bytes(b"\x1f\x8b not gzip data at all")
    for name in ("bad.zip", "bad.tar.gz"):
        f, _, scanned, notes = scan_archive_ex(tmp_path / name)
        assert f == [] and scanned == 0 and any("could not be read" in n for n in notes)


def test_skipped_folders_and_binaries_inside_archives_are_not_scanned(tmp_path):
    z = make_zip(tmp_path / "a.zip", {"node_modules/x/.env": ENV, "img.png": ENV, "blob.bin": b"\x00\x01" * 50 + ENV})
    f, _, _, _ = scan_archive_ex(z)
    assert f == []


def test_directory_scan_opens_archives_only_when_asked(tmp_path):
    make_zip(tmp_path / "release.zip", {"conf/.env": ENV})
    assert scan_directory_ex(tmp_path)[0] == []
    f, _, stats = scan_directory_ex(tmp_path, scan_archives=True)
    assert SecretType.STRIPE_SECRET in types(f) and stats.archives_scanned == 1


def test_ignore_file_applies_to_archives(tmp_path):
    make_zip(tmp_path / "release.zip", {"conf/.env": ENV})
    (tmp_path / "AysalScanignore").write_text("release.zip\n", encoding="utf-8")
    assert scan_directory_ex(tmp_path, scan_archives=True)[0] == []


def test_cli_scans_an_archive_given_directly_and_via_flag(tmp_path):
    make_zip(tmp_path / "release.zip", {"conf/.env": ENV})
    assert runner.invoke(app, ["scan", str(tmp_path / "release.zip"), "--no-blast-radius"]).exit_code == 1
    assert runner.invoke(app, ["scan", str(tmp_path), "--no-blast-radius"]).exit_code == 0
    assert runner.invoke(app, ["scan", str(tmp_path), "--no-blast-radius", "--archives"]).exit_code == 1


def test_is_archive_name():
    assert all(is_archive_name(n) for n in ("a.ZIP", "b.tar.gz", "c.whl", "d.TGZ"))
    assert not any(is_archive_name(n) for n in ("a.txt", "zip", "tar", "a.gz"))


# ---------------------------------------------------------------------------
# Docker / OCI image tarballs
# ---------------------------------------------------------------------------

def docker_image(path: Path, layer_files: list, env=None) -> Path:
    config = json.dumps({"config": {"Env": env or []}, "history": [{"created_by": "RUN true"}]}).encode()
    layers = [make_tar_bytes(files) for files in layer_files]
    names = [f"layer{i}/layer.tar" for i in range(len(layers))]
    manifest = json.dumps([{"Config": "config.json", "Layers": names}]).encode()
    members = {"manifest.json": manifest, "config.json": config, **dict(zip(names, layers))}
    path.write_bytes(make_tar_bytes(members))
    return path


def test_docker_image_layer_file_and_env_are_scanned(tmp_path):
    img = docker_image(tmp_path / "app.tar",
                       [{"etc/hostname": b"x"}, {"app/.env": ENV, "app/main.py": b"print(1)"}],
                       env=["PATH=/usr/bin", "API_KEY=" + "aB3dE5gH7jK9mN1pQ3rS5tU7vW9"])
    assert is_image_tar(img)
    f, _, _, _ = scan_archive_ex(img)
    paths = {x.file_path for x in f}
    assert any(p.endswith("app.tar!layer2!/app/.env") for p in paths)
    assert any(p.endswith("app.tar!config") for p in paths)           # ENV baked into the image


def test_docker_whiteout_markers_are_skipped(tmp_path):
    img = docker_image(tmp_path / "a.tar", [{"app/.wh..env": ENV}])
    assert scan_archive_ex(img)[0] == []


def test_oci_layout_is_followed_through_index_and_manifest(tmp_path):
    layer = gzip.compress(make_tar_bytes({"srv/.env": ENV}))
    config = json.dumps({"config": {"Env": []}}).encode()

    def blob(data):
        return "sha256:" + hashlib.sha256(data).hexdigest()

    manifest = json.dumps({"config": {"digest": blob(config)}, "layers": [{"digest": blob(layer)}]}).encode()
    index = json.dumps({"manifests": [{"digest": blob(manifest)}]}).encode()
    members = {"index.json": index, "oci-layout": b"{}"}
    for data in (config, layer, manifest):
        members["blobs/sha256/" + blob(data).split(":")[1]] = data
    img = tmp_path / "oci.tar"
    img.write_bytes(make_tar_bytes(members))
    assert is_image_tar(img)
    f, _, _, _ = scan_archive_ex(img)
    assert SecretType.STRIPE_SECRET in types(f) and f[0].file_path.endswith("!layer1!/srv/.env")


def test_a_plain_tar_is_not_an_image(tmp_path):
    (tmp_path / "plain.tar").write_bytes(make_tar_bytes({"a.txt": b"x"}))
    assert not is_image_tar(tmp_path / "plain.tar")


def test_cli_scans_an_image_tarball(tmp_path):
    img = docker_image(tmp_path / "app.tar", [{"app/.env": ENV}])
    out = runner.invoke(app, ["scan", str(img), "--no-blast-radius"])
    assert out.exit_code == 1


# ---------------------------------------------------------------------------
# --since
# ---------------------------------------------------------------------------

def _git(cwd, *a):
    return subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True, text=True, encoding="utf-8").stdout.strip()


@pytest.fixture
def repo(tmp_path):
    _git(tmp_path, "init", "-q", "-b", "main")
    _git(tmp_path, "config", "user.email", "t@t.t")
    _git(tmp_path, "config", "user.name", "t")
    shas = []
    for name, text in (("a.txt", "one\n"), ("leak.env", f"STRIPE={STRIPE}\n"), ("c.txt", "three\n")):
        (tmp_path / name).write_text(text, encoding="utf-8")
        _git(tmp_path, "add", "-A")
        _git(tmp_path, "commit", "-q", "-m", name)
        shas.append(_git(tmp_path, "rev-parse", "HEAD"))
    return tmp_path, shas


@pytest.mark.parametrize("backend", ["", "gitpython"])
def test_since_scans_only_newer_commits(repo, monkeypatch, backend):
    monkeypatch.setenv("AYSAL_SCAN_GIT_BACKEND", backend)
    path, (a, b, c) = repo
    assert [f.secret_type for f in scan_commits_ex(path, since=a).findings] == [SecretType.STRIPE_SECRET]
    assert scan_commits_ex(path, since=b).findings == []
    assert scan_commits_ex(path, since=a).commits_scanned == 2
    assert scan_commits_ex(path, since="HEAD").commits_scanned == 0


def test_since_rejects_unknown_and_option_like_refs(repo):
    path, _ = repo
    for bad in ("nope", "--all", "-n1", ""):
        with pytest.raises(ValueError):
            scan_commits_ex(path, since=bad)


def test_cli_since(repo):
    path, (a, b, c) = repo
    assert runner.invoke(app, ["scan", str(path), "--since", a, "--no-blast-radius"]).exit_code == 1
    assert runner.invoke(app, ["scan", str(path), "--since", b, "--no-blast-radius"]).exit_code == 0
    bad = runner.invoke(app, ["scan", str(path), "--since", "nope", "--no-blast-radius"])
    assert bad.exit_code == 2 and "not a commit" in bad.output
    both = runner.invoke(app, ["scan", str(path), "--since", a, "--full-history"])
    assert both.exit_code == 2


# ---------------------------------------------------------------------------
# Verifier audit and rule list
# ---------------------------------------------------------------------------

def test_every_default_verifier_is_read_only():
    """The safety promise, enforced: nothing that is on by default may use a write-type request."""
    rows = describe_verifiers()
    assert len(rows) >= 30
    for r in rows:
        if r["default_on"]:
            assert r["read_only"], f"{r['checker']} uses {r['methods']}"
    posting = {r["checker"] for r in rows if r["default_on"] and "POST" in r["methods"]}
    assert posting <= READ_ONLY_POSTS


def test_the_only_write_type_verifier_is_opt_in():
    off = [r for r in describe_verifiers() if not r["default_on"]]
    assert [r["secret_type"] for r in off] == [SecretType.SLACK_WEBHOOK.value]
    assert off[0]["methods"] == ["POST"] and not off[0]["read_only"]


def test_every_verifier_names_where_it_connects():
    for r in describe_verifiers():
        assert r["endpoints"] and all(r["endpoints"])
    aws = next(r for r in describe_verifiers() if r["secret_type"] == SecretType.AWS_ACCESS_KEY.value)
    assert aws["read_only"] and "get_caller_identity" in " ".join(aws["endpoints"])


def test_verifiers_and_rules_commands():
    v = runner.invoke(app, ["verifiers", "--json"])
    assert v.exit_code == 0 and len(json.loads(_plain(v.output))) == len(describe_verifiers())
    assert "opt-in" in _plain(runner.invoke(app, ["verifiers"]).output)
    r = runner.invoke(app, ["rules", "--json"])
    data = json.loads(_plain(r.output))
    assert len(data) == len(PATTERNS) and {"rule_id", "severity", "keywords"} <= set(data[0])
    assert runner.invoke(app, ["rules"]).exit_code == 0


# ---------------------------------------------------------------------------
# Real-world image layout and unreadable files (found by a real `docker save` run)
# ---------------------------------------------------------------------------

def modern_docker_save(path: Path, files: dict, env=None, gzip_layer=True) -> Path:
    """Layout written by current Docker: manifest.json AND index.json, blobs/sha256/*, dir entries."""
    layer = make_tar_bytes(files)
    layer = gzip.compress(layer) if gzip_layer else layer
    config = json.dumps({"config": {"Env": env or []}, "rootfs": {"type": "layers"}}).encode()
    h = lambda b: hashlib.sha256(b).hexdigest()          # noqa: E731
    manifest_doc = json.dumps({"schemaVersion": 2, "config": {"digest": "sha256:" + h(config)},
                               "layers": [{"digest": "sha256:" + h(layer)}]}).encode()
    docker_manifest = json.dumps([{"Config": f"blobs/sha256/{h(config)}", "RepoTags": ["img:latest"],
                                   "Layers": [f"blobs/sha256/{h(layer)}"]}]).encode()
    index = json.dumps({"schemaVersion": 2, "manifests": [{"digest": "sha256:" + h(manifest_doc)}]}).encode()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for d in ("blobs", "blobs/sha256"):
            info = tarfile.TarInfo(d)
            info.type = tarfile.DIRTYPE
            tf.addfile(info)
        for name, data in (("blobs/sha256/" + h(config), config), ("blobs/sha256/" + h(layer), layer),
                           ("blobs/sha256/" + h(manifest_doc), manifest_doc), ("index.json", index),
                           ("manifest.json", docker_manifest), ("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'),
                           ("repositories", b'{"img":{"latest":"x"}}')):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    path.write_bytes(buf.getvalue())
    return path


@pytest.mark.parametrize("gzip_layer", [True, False])
def test_modern_docker_save_layout_is_scanned(tmp_path, gzip_layer):
    img = modern_docker_save(tmp_path / "leaktest.tar", {"app/.env": ENV, "etc/os-release": b"NAME=x\n"},
                             env=["API_TOKEN=aB3dE5gH7jK9mN1pQ3rS5tU7vW9"], gzip_layer=gzip_layer)
    assert is_image_tar(img)
    f, _, scanned, notes = scan_archive_ex(img)
    assert notes == [] and scanned >= 3
    paths = {x.file_path for x in f}
    assert any(p.endswith("!layer1!/app/.env") for p in paths)
    assert any(p.endswith("!config") for p in paths)                 # ENV baked into the image config


def test_cli_scans_a_modern_docker_save(tmp_path):
    img = modern_docker_save(tmp_path / "leaktest.tar", {"app/.env": ENV})
    out = runner.invoke(app, ["scan", str(img), "--no-blast-radius", "--min-severity", "INFO"])
    assert out.exit_code == 1 and ".env" in out.output


def test_an_explicit_archive_that_cannot_be_read_is_an_error_not_a_clean_pass(tmp_path):
    bad = tmp_path / "broken.tar.gz"
    bad.write_bytes(b"\x1f\x8b this is not a valid gzip stream")
    out = runner.invoke(app, ["scan", str(bad), "--no-blast-radius"])
    assert out.exit_code == 2 and "Nothing could be read" in out.output


def test_an_empty_but_valid_zip_is_a_clean_pass(tmp_path):
    z = tmp_path / "empty.zip"
    zipfile.ZipFile(z, "w").close()
    assert runner.invoke(app, ["scan", str(z), "--no-blast-radius"]).exit_code == 0


@pytest.mark.skipif(not hasattr(__import__("os"), "geteuid") or __import__("os").geteuid() == 0,
                    reason="needs a non-root POSIX user (root can read any file)")
def test_permission_denied_is_explained_with_the_fix(tmp_path):
    import os
    z = make_zip(tmp_path / "locked.zip", {"a/.env": ENV})
    os.chmod(z, 0)
    try:
        _, _, scanned, notes = scan_archive_ex(z)
        assert scanned == 0
        text = " ".join(notes)
        assert "Permission denied" in text and "sudo chown" in text
        out = runner.invoke(app, ["scan", str(z), "--no-blast-radius"])
        assert out.exit_code == 2 and "sudo chown" in out.output
    finally:
        os.chmod(z, 0o600)
