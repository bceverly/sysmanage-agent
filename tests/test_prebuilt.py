# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""scripts/prebuilt.py: keys, the lock, reproducible packs, and a fetch that
uses a stored file only when its bytes match the lock (ROADMAP 28.39).

The same file in sysmanage, sysmanage-agent and sysmanage-professional-plus.
"""

import datetime
import importlib.util
import io
import shutil
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location(
    "prebuilt", ROOT / "scripts" / "prebuilt.py"
)
prebuilt = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(prebuilt)

KEY = "a" * 64


@pytest.fixture(name="tree")
def fixture_tree(tmp_path):
    src = tmp_path / "src"
    (src / "sub").mkdir(parents=True)
    (src / "a.whl").write_bytes(b"wheel-a")
    (src / "sub" / "b.txt").write_text("b", encoding="utf-8")
    tool = src / "tool"
    tool.write_text("#!/bin/sh\n", encoding="utf-8")
    tool.chmod(0o700)
    return src


def test_the_key_covers_files_and_values_and_ignores_file_order(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    Path("x").write_text("1", encoding="utf-8")
    Path("y").write_text("2", encoding="utf-8")
    base = prebuilt.compute_key("item", ["x", "y"], ["riscv64"])
    assert base == prebuilt.compute_key("item", ["y", "x"], ["riscv64"])
    assert base != prebuilt.compute_key("item", ["x", "y"], ["s390x"])
    assert base != prebuilt.compute_key("other", ["x", "y"], ["riscv64"])
    Path("y").write_text("3", encoding="utf-8")
    assert base != prebuilt.compute_key("item", ["x", "y"], ["riscv64"])
    with pytest.raises(FileNotFoundError):
        prebuilt.compute_key("item", ["missing"], [])


def test_pack_is_reproducible_and_normalizes_owners_times_and_modes(tree, tmp_path):
    one, two = tmp_path / "1.tar.gz", tmp_path / "2.tar.gz"
    first = prebuilt.pack(tree, one)
    for path in tree.rglob("*"):
        path.touch()  # new mtimes must not change the bytes
    assert prebuilt.pack(tree, two) == first
    assert one.read_bytes() == two.read_bytes()
    with tarfile.open(one) as tar:
        members = {m.name: m for m in tar.getmembers()}
    assert list(members) == sorted(members)
    assert members["tool"].mode == 0o755 and members["a.whl"].mode == 0o644
    assert all(m.uid == 0 and m.mtime == 0 and not m.uname for m in members.values())


def test_pack_refuses_symlinks(tree, tmp_path):
    (tree / "link").symlink_to("a.whl")
    with pytest.raises(ValueError):
        prebuilt.pack(tree, tmp_path / "x.tar.gz")


def test_unpack_refuses_a_path_out_of_the_destination(tmp_path):
    evil = tmp_path / "evil.tar.gz"
    with tarfile.open(evil, "w:gz") as tar:
        info = tarfile.TarInfo("../escaped")
        data = b"x"
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    with pytest.raises(tarfile.TarError):
        prebuilt.unpack(evil, tmp_path / "dest")
    assert not (tmp_path / "escaped").exists()


def test_the_lock_round_trips_merges_and_rejects_garbage(tmp_path):
    lock, new = tmp_path / "prebuilt.lock", tmp_path / "new.lock"
    new.write_text(f"wheels-riscv64 {KEY} {'b' * 64} 12\n", encoding="utf-8")
    assert prebuilt.merge_lock(lock, new) == 1
    assert prebuilt.merge_lock(lock, new) == 0
    assert prebuilt.read_lock(lock) == {("wheels-riscv64", KEY): ("b" * 64, 12)}
    assert lock.read_text(encoding="utf-8").startswith(prebuilt.LOCK_HEADER)
    lock.write_text("wheels-riscv64 not-a-key\n", encoding="utf-8")
    with pytest.raises(ValueError):
        prebuilt.read_lock(lock)
    lock.write_text(f"wheels-riscv64 {KEY} {'b' * 64} 12\n\n", encoding="utf-8")
    assert len(prebuilt.read_lock(lock)) == 1
    lock.write_text(f"Wheels {KEY} {'b' * 64} 12\n", encoding="utf-8")
    with pytest.raises(ValueError):
        prebuilt.read_lock(lock)


def test_the_signed_request_is_sigv4_for_r2(monkeypatch):
    monkeypatch.setenv("PREBUILT_R2_ACCOUNT_ID", "acct")
    monkeypatch.setenv("PREBUILT_R2_ACCESS_KEY_ID", "AKID")
    monkeypatch.setenv("PREBUILT_R2_SECRET_ACCESS_KEY", "secret")
    monkeypatch.delenv("PREBUILT_R2_BUCKET", raising=False)
    now = datetime.datetime(2026, 12, 30, 12, 0, 0, tzinfo=datetime.timezone.utc)
    req = prebuilt.signed_request("GET", "item/k/s.tar.gz", now=now)
    assert (
        req.full_url
        == "https://acct.r2.cloudflarestorage.com/sysmanage-prebuilt/item/k/s.tar.gz"
    )
    auth = req.get_header("Authorization")
    assert auth.startswith(
        "AWS4-HMAC-SHA256 Credential=AKID/20261230/auto/s3/aws4_request,"
    )
    assert "SignedHeaders=host;x-amz-content-sha256;x-amz-date" in auth
    again = prebuilt.signed_request("GET", "item/k/s.tar.gz", now=now)
    assert again.get_header("Authorization") == auth


def _fake_r2(monkeypatch, objects):
    def download(object_key, out):
        if object_key not in objects:
            return False
        shutil.copyfile(objects[object_key], out)
        return True

    monkeypatch.setattr(prebuilt, "download", download)


def _fetch(tmp_path, lock, dest):
    return prebuilt.main(
        [
            "fetch",
            "--item",
            "wheels-riscv64",
            "--key",
            KEY,
            "--dest",
            str(dest),
            "--lock",
            str(lock),
        ]
    )


def test_fetch_unpacks_a_file_that_matches_the_lock(
    tree, tmp_path, monkeypatch, capsys
):
    archive = tmp_path / "w.tar.gz"
    sha, size = prebuilt.pack(tree, archive)
    lock = tmp_path / "prebuilt.lock"
    lock.write_text(f"wheels-riscv64 {KEY} {sha} {size}\n", encoding="utf-8")
    _fake_r2(monkeypatch, {f"wheels-riscv64/{KEY}/{sha}.tar.gz": archive})
    dest = tmp_path / "dest"
    assert _fetch(tmp_path, lock, dest) == 0
    assert "hit=true" in capsys.readouterr().out
    assert (dest / "sub" / "b.txt").read_text(encoding="utf-8") == "b"


def test_fetch_refuses_bytes_that_do_not_match_the_lock(
    tree, tmp_path, monkeypatch, capsys
):
    archive = tmp_path / "w.tar.gz"
    sha, size = prebuilt.pack(tree, archive)
    tampered = tmp_path / "t.tar.gz"
    (tree / "a.whl").write_bytes(b"backdoored")
    prebuilt.pack(tree, tampered)
    lock = tmp_path / "prebuilt.lock"
    lock.write_text(f"wheels-riscv64 {KEY} {sha} {size}\n", encoding="utf-8")
    # R2 serves other bytes under the locked name: never unpacked.
    _fake_r2(monkeypatch, {f"wheels-riscv64/{KEY}/{sha}.tar.gz": tampered})
    dest = tmp_path / "dest"
    assert _fetch(tmp_path, lock, dest) == 0
    out = capsys.readouterr().out
    assert "hit=false" in out and "NOT USED" in out
    assert not dest.exists()


def test_fetch_misses_quietly_without_a_lock_entry_or_an_object(
    tmp_path, monkeypatch, capsys
):
    lock = tmp_path / "prebuilt.lock"
    _fake_r2(monkeypatch, {})
    assert _fetch(tmp_path, lock, tmp_path / "d") == 0
    assert "hit=false" in capsys.readouterr().out
    lock.write_text(f"wheels-riscv64 {KEY} {'c' * 64} 5\n", encoding="utf-8")
    assert _fetch(tmp_path, lock, tmp_path / "d") == 0
    assert "hit=false" in capsys.readouterr().out


def test_a_failed_attestation_is_a_miss(tree, tmp_path, monkeypatch, capsys):
    archive = tmp_path / "w.tar.gz"
    sha, size = prebuilt.pack(tree, archive)
    bundle = tmp_path / "b.json"
    bundle.write_text("{}", encoding="utf-8")
    lock = tmp_path / "prebuilt.lock"
    lock.write_text(f"wheels-riscv64 {KEY} {sha} {size}\n", encoding="utf-8")
    _fake_r2(
        monkeypatch,
        {
            f"wheels-riscv64/{KEY}/{sha}.tar.gz": archive,
            f"wheels-riscv64/{KEY}/{sha}.tar.gz.sigstore.json": bundle,
        },
    )
    monkeypatch.setattr(prebuilt, "verify_attestation", lambda *a: False)
    dest = tmp_path / "dest"
    code = prebuilt.main(
        [
            "fetch",
            "--item",
            "wheels-riscv64",
            "--key",
            KEY,
            "--dest",
            str(dest),
            "--lock",
            str(lock),
            "--signer-workflow",
            "o/r/.github/workflows/prebuild.yml",
        ]
    )
    assert code == 0 and "hit=false" in capsys.readouterr().out and not dest.exists()


def test_key_reports_whether_the_lock_already_has_it(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    Path("x").write_text("1", encoding="utf-8")
    lock = tmp_path / "prebuilt" / "g.lock"
    assert (
        prebuilt.main(["key", "--item", "w", "--file", "x", "--lock", str(lock)]) == 0
    )
    out = capsys.readouterr().out
    assert "locked=false" in out
    key = out.split("key=")[1].split()[0]
    lines = tmp_path / "lines"
    lines.write_text(f"w {key} {'b' * 64} 3\n", encoding="utf-8")
    assert (
        prebuilt.main(["lock-merge", "--lines", str(lines), "--lock", str(lock)]) == 0
    )
    capsys.readouterr()
    assert (
        prebuilt.main(["key", "--item", "w", "--file", "x", "--lock", str(lock)]) == 0
    )
    assert "locked=true" in capsys.readouterr().out


def test_key_globs_expand_like_hashfiles(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "d" / "e").mkdir(parents=True)
    Path("d/a").write_text("1", encoding="utf-8")
    Path("d/e/b").write_text("2", encoding="utf-8")
    Path("d/.h").write_text("3", encoding="utf-8")
    assert prebuilt.expand_inputs(["d/**"]) == ["d/.h", "d/a", "d/e/b"]
    assert prebuilt.compute_key("i", ["d/**"], []) == prebuilt.compute_key(
        "i", ["d/e/b", "d/a", "d/.h"], []
    )
    with pytest.raises(FileNotFoundError):
        prebuilt.expand_inputs(["nothing/**"])


def test_a_filtered_input_ignores_the_lines_every_release_rewrites(
    tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    Path("APKBUILD").write_text("pkgver=1.0\nbuild\n", encoding="utf-8")
    one = prebuilt.compute_key("i", ["APKBUILD!^pkgver="], [])
    Path("APKBUILD").write_text("pkgver=2.0\nbuild\n", encoding="utf-8")
    assert prebuilt.compute_key("i", ["APKBUILD!^pkgver="], []) == one
    Path("APKBUILD").write_text("pkgver=2.0\nbuild changed\n", encoding="utf-8")
    assert prebuilt.compute_key("i", ["APKBUILD!^pkgver="], []) != one
    assert prebuilt.compute_key("i", ["APKBUILD"], []) != one
    with pytest.raises(FileNotFoundError):
        prebuilt.compute_key("i", ["missing!^x"], [])


def _verify_cache(lock, dest):
    return prebuilt.main(
        [
            "verify-cache",
            "--item",
            "wheels-riscv64",
            "--key",
            KEY,
            "--dest",
            str(dest),
            "--lock",
            str(lock),
        ]
    )


def test_a_cache_restore_that_packs_to_the_locked_bytes_is_used(tree, tmp_path, capsys):
    sha, size = prebuilt.pack(tree, tmp_path / "w.tar.gz")
    lock = tmp_path / "prebuilt.lock"
    lock.write_text(f"wheels-riscv64 {KEY} {sha} {size}\n", encoding="utf-8")
    assert _verify_cache(lock, tree) == 0
    assert "hit=true" in capsys.readouterr().out
    assert (tree / "a.whl").read_bytes() == b"wheel-a"


def test_a_poisoned_cache_restore_is_emptied_not_used(tree, tmp_path, capsys):
    sha, size = prebuilt.pack(tree, tmp_path / "w.tar.gz")
    lock = tmp_path / "prebuilt.lock"
    lock.write_text(f"wheels-riscv64 {KEY} {sha} {size}\n", encoding="utf-8")
    (tree / "a.whl").write_bytes(b"backdoored")
    assert _verify_cache(lock, tree) == 0
    out = capsys.readouterr().out
    assert "hit=false" in out and "NOT USED" in out
    assert tree.is_dir() and not any(tree.iterdir())


def test_an_unlocked_cache_restore_is_not_used(tree, tmp_path, capsys):
    # Without a lock line nothing can vouch for it, and on main an unchecked
    # restore would otherwise be packed, attested and locked as our build.
    lock = tmp_path / "prebuilt.lock"
    lock.write_text("", encoding="utf-8")
    assert _verify_cache(lock, tree) == 0
    assert "hit=false" in capsys.readouterr().out
    assert not any(tree.iterdir())


def test_a_cache_restore_holding_a_link_is_not_used(tree, tmp_path, capsys):
    sha, size = prebuilt.pack(tree, tmp_path / "w.tar.gz")
    lock = tmp_path / "prebuilt.lock"
    lock.write_text(f"wheels-riscv64 {KEY} {sha} {size}\n", encoding="utf-8")
    (tree / "link").symlink_to("/etc/passwd")
    assert _verify_cache(lock, tree) == 0
    assert "hit=false" in capsys.readouterr().out
    assert not any(tree.iterdir())
