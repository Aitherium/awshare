"""Regression tests for awshare stdlib-only import, pre-validation, and encryption hardening."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tarfile
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from awshare import (
    ChunkManifest,
    ObjectStore,
    Part,
    ShareError,
    VerificationFailedError,
    decrypt_artifact,
    digest_file,
    encrypt_artifact,
    fetch,
    fetch_verified,
    publish,
    record_awdit_receipt,
    restore_from_encrypted,
)


def test_awshare_imports_cleanly_without_cryptography() -> None:
    """`import awshare` must stay stdlib-only even when `cryptography` is absent."""
    code = (
        "import sys\n"
        "sys.modules['cryptography'] = None\n"
        "sys.modules['cryptography.hazmat'] = None\n"
        "sys.modules['cryptography.hazmat.primitives'] = None\n"
        "sys.modules['cryptography.hazmat.primitives.ciphers'] = None\n"
        "sys.modules['cryptography.hazmat.primitives.ciphers.aead'] = None\n"
        "import awshare\n"
        "assert hasattr(awshare, 'publish') and hasattr(awshare, 'fetch')\n"
        "try:\n"
        "    awshare.encrypt_artifact(b'hi')\n"
        "except awshare.ShareError as exc:\n"
        "    assert 'cryptography' in str(exc)\n"
        "else:\n"
        "    raise AssertionError('expected ShareError when cryptography is blocked')\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout


def test_publish_is_deterministic_across_seconds_and_rejects_traversal_label(
    tmp_path: Path,
) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.txt").write_text("deterministic\n", encoding="utf-8")

    out1 = tmp_path / "out1"
    out2 = tmp_path / "out2"
    m1 = publish(src, out1, name="pkg")
    time.sleep(1.05)
    m2 = publish(src, out2, name="pkg")
    assert m1.digest == m2.digest
    assert (out1 / "pkg.tar.gz").read_bytes() == (out2 / "pkg.tar.gz").read_bytes()

    for bad in ("../escape", "a/b", ".hidden", "..", "x\x00y"):
        with pytest.raises(ShareError):
            publish(src, tmp_path / "bad", name=bad)


def test_fetch_prevalidates_members_and_seal_before_writing_to_dest(tmp_path: Path) -> None:
    """Member #1 must NOT be written if member #2 is a symlink or traversal or seal fails."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "good.txt").write_text("first", encoding="utf-8")
    out = tmp_path / "out"
    publish(src, out, name="bundle")
    manifest_path = out / "bundle.awshare.json"
    archive = out / "bundle.tar.gz"

    # Build an archive with a valid first member followed by a symlink second member.
    with tarfile.open(archive, "w:gz") as tf:
        data = b"first"
        ti1 = tarfile.TarInfo("good.txt")
        ti1.size = len(data)
        tf.addfile(ti1, io.BytesIO(data))
        ti2 = tarfile.TarInfo("evil_link")
        ti2.type = tarfile.SYMTYPE
        ti2.linkname = "/etc/passwd"
        tf.addfile(ti2)

    doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    doc["digest"] = digest_file(archive)
    doc["size"] = archive.stat().st_size
    manifest_path.write_text(json.dumps(doc), encoding="utf-8")

    dest = tmp_path / "dest_symlink"
    with pytest.raises(ShareError, match="non-regular"):
        fetch(manifest_path, dest)
    assert not dest.exists(), "good.txt must not be written when a later member is invalid"

    # Sealed bundle with wrong expected key must leave ZERO files in dest.
    import awseal

    key_a = tmp_path / "a.key"
    key_b = tmp_path / "b.key"
    awseal.keygen(key_a)
    awseal.keygen(key_b)
    pub_b = awseal.public_key_hex(path=key_b)

    sealed_src = tmp_path / "sealed_src"
    sealed_src.mkdir()
    (sealed_src / "data.txt").write_text("signed-by-a", encoding="utf-8")
    sealed_out = tmp_path / "sealed_out"
    publish(sealed_src, sealed_out, name="signed", seal=True, key_path=key_a)

    sealed_dest = tmp_path / "sealed_dest"
    with pytest.raises(VerificationFailedError):
        fetch(sealed_out / "signed.awshare.json", sealed_dest, expect_key=pub_b)
    assert not sealed_dest.exists(), "untrusted sealed bundle must not land files in dest"


def test_chunk_manifest_refuses_traversal_and_bool_sizes() -> None:
    for bad_part in ("../escape.part0", "/etc/passwd", "sub/a.part0", ".hidden", "a\x00b"):
        m = ChunkManifest(
            version=1,
            name="model.bin",
            total_bytes=10,
            part_size=10,
            parts=[Part(name=bad_part, index=0, offset=0, size=10)],
        )
        with pytest.raises(ShareError):
            m.validate()

    m_bool = ChunkManifest(
        version=1,
        name="model.bin",
        total_bytes=True,  # type: ignore[arg-type]
        part_size=10,
        parts=[Part(name="model.bin.part0", index=0, offset=0, size=1)],
    )
    with pytest.raises(ShareError):
        m_bool.validate()


def test_fetch_verified_rejects_non_hex_digest(tmp_path: Path) -> None:
    src = tmp_path / "s.bin"
    src.write_bytes(b"hello")
    with pytest.raises(ShareError):
        fetch_verified(src, tmp_path / "d.bin", "z" * 64)
    assert not (tmp_path / "d.bin").exists()


def test_object_store_materialize_atomic_and_replaces_existing_link(tmp_path: Path) -> None:
    store = ObjectStore(tmp_path / "store")
    src1 = tmp_path / "f1.bin"
    src2 = tmp_path / "f2.bin"
    src1.write_bytes(b"version-1")
    src2.write_bytes(b"version-2")
    d1, _ = store.put(src1)
    d2, _ = store.put(src2)

    dst = tmp_path / "out" / "file.bin"
    store.materialize(d1, dst, link=True)
    assert dst.read_bytes() == b"version-1"
    store.materialize(d2, dst, link=True)
    assert dst.read_bytes() == b"version-2"


def test_awdit_receipt_uses_string_event_and_structured_data(tmp_path: Path) -> None:
    import awdit

    env = encrypt_artifact(b"secret-body", filename="secret.pdf")
    log = tmp_path / "audit.jsonl"
    rec = record_awdit_receipt(env, audit_log_path=log, subject_id="alice")
    assert rec["event"] == "artifact.encrypted.publish"
    assert rec["data"]["artifact_id"] == env.artifact_id
    assert rec["data"]["subject_id"] == "alice"
    assert "secret-body" not in log.read_text(encoding="utf-8")
    assert "secret.pdf" not in log.read_text(encoding="utf-8")
    assert awdit.verify(log).ok is True


def test_decrypt_artifact_verifies_embedded_seal_fail_closed(tmp_path: Path) -> None:
    import awseal

    key_a = tmp_path / "a.key"
    key_b = tmp_path / "b.key"
    awseal.keygen(key_a)
    awseal.keygen(key_b)
    pub_a = awseal.public_key_hex(path=key_a)
    pub_b = awseal.public_key_hex(path=key_b)

    sealed_env = encrypt_artifact(b"payload", filename="doc.txt", seal=True, key_path=key_a)
    dec = decrypt_artifact(
        sealed_env.ciphertext,
        sealed_env.key_b64url,
        expected_artifact_id=sealed_env.artifact_id,
        expect_key=pub_a,
    )
    assert dec.payload == b"payload"

    with pytest.raises(VerificationFailedError):
        decrypt_artifact(sealed_env.ciphertext, sealed_env.key_b64url, expect_key=pub_b)

    unsealed_env = encrypt_artifact(b"plain", filename="doc.txt", seal=False)
    with pytest.raises(VerificationFailedError):
        decrypt_artifact(unsealed_env.ciphertext, unsealed_env.key_b64url, expect_key=pub_a)


def test_restore_from_encrypted_refuses_symlinks_and_rolls_back_on_swap_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Symlink inside decrypted tar is refused
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        ti = tarfile.TarInfo("evil_link")
        ti.type = tarfile.SYMTYPE
        ti.linkname = "/etc/passwd"
        tf.addfile(ti)
    env = encrypt_artifact(buf.getvalue(), filename="evil.tar.gz")
    with pytest.raises(ShareError, match="non-regular"):
        restore_from_encrypted(env.ciphertext, env.key_b64url, tmp_path / "dst1")

    # 2. Failed stage.rename(dest) rolls back existing dest from .prev
    buf2 = io.BytesIO()
    with tarfile.open(fileobj=buf2, mode="w:gz") as tf:
        data = b"new-content"
        ti = tarfile.TarInfo("a.txt")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    env2 = encrypt_artifact(buf2.getvalue(), filename="good.tar.gz")

    dest = tmp_path / "existing"
    dest.mkdir()
    (dest / "orig.txt").write_text("keep-me", encoding="utf-8")

    orig_rename = Path.rename

    def flaky_rename(self: Path, target):
        if self.name.startswith(".existing.stage-"):
            raise OSError("simulated swap failure")
        return orig_rename(self, target)

    monkeypatch.setattr(Path, "rename", flaky_rename)
    with pytest.raises(OSError, match="simulated swap failure"):
        restore_from_encrypted(env2.ciphertext, env2.key_b64url, dest)
    assert (dest / "orig.txt").read_text(encoding="utf-8") == "keep-me"
