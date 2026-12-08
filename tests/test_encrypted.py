"""Unit tests for zero-knowledge encrypted artifacts (awshare + awseal + awdit)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_PKG_ROOT = Path(__file__).resolve().parents[1]
_AWSEAL_ROOT = _PKG_ROOT.parent / "awseal"
_AWDIT_ROOT = _PKG_ROOT.parent / "awdit"
_AWIAM_ROOT = _PKG_ROOT.parent / "awiam"
_AWNBOARD_ROOT = _PKG_ROOT.parent / "awnboard"
_AWRECOVER_ROOT = _PKG_ROOT.parent / "awrecover"
for p in (_PKG_ROOT, _AWSEAL_ROOT, _AWDIT_ROOT, _AWIAM_ROOT, _AWNBOARD_ROOT, _AWRECOVER_ROOT):
    if p.exists() and str(p) not in sys.path:
        sys.path.insert(0, str(p))

from awshare.encrypted import (  # noqa: E402
    MAGIC,
    decrypt_artifact,
    encrypt_artifact,
    publish_governed_encrypted,
    record_awdit_receipt,
    restore_from_encrypted,
    snapshot_and_publish_encrypted,
)
from awshare.store import ShareError, VerificationFailedError  # noqa: E402


def test_encrypt_and_decrypt_fail_closed_without_cryptography(monkeypatch):
    import awshare.encrypted as enc

    def _missing():
        raise ShareError("encrypted artifacts require the `cryptography` package")

    monkeypatch.setattr(enc, "_require_aesgcm", _missing)
    with pytest.raises(ShareError, match="cryptography"):
        encrypt_artifact(b"payload")
    fake_wire = MAGIC + (b"\x00" * 12) + (b"\x00" * 32)
    fake_key = "A" * 43
    with pytest.raises(ShareError, match="cryptography"):
        decrypt_artifact(fake_wire, fake_key)


def test_encrypt_decrypt_roundtrip_and_zero_plaintext_in_ciphertext():
    pytest.importorskip("cryptography")
    secret_payload = b"TOP-SECRET-CLIENT-REPORT-998877"
    env = encrypt_artifact(
        secret_payload,
        filename="secret-report.md",
        mime="text/markdown; charset=utf-8",
        meta={"owner": "local"},
    )
    assert env.ciphertext.startswith(MAGIC)
    assert len(env.artifact_id) == 64
    # Ciphertext must never contain plaintext or filename
    assert secret_payload not in env.ciphertext
    assert b"secret-report.md" not in env.ciphertext
    assert "#k=" in env.share_url("https://artifact.aitherium.com")

    dec = decrypt_artifact(env.ciphertext, env.key_b64url, expected_artifact_id=env.artifact_id)
    assert dec.filename == "secret-report.md"
    assert dec.mime == "text/markdown; charset=utf-8"
    assert dec.payload == secret_payload
    assert dec.plaintext_sha256 == env.plaintext_sha256


def test_tampered_ciphertext_or_wrong_key_fails_closed():
    pytest.importorskip("cryptography")
    env = encrypt_artifact(b"sensitive bytes", filename="doc.txt")
    # Wrong key
    other = encrypt_artifact(b"other")
    with pytest.raises(VerificationFailedError):
        decrypt_artifact(env.ciphertext, other.key_b64url)
    # Tampered byte
    bad = bytearray(env.ciphertext)
    bad[-1] ^= 0xFF
    with pytest.raises(VerificationFailedError):
        decrypt_artifact(bytes(bad), env.key_b64url)
    # Digest mismatch
    with pytest.raises(VerificationFailedError):
        decrypt_artifact(env.ciphertext, env.key_b64url, expected_artifact_id="0" * 64)


def test_awseal_provenance_inside_encrypted_envelope(tmp_path: Path):
    pytest.importorskip("cryptography")
    awseal = pytest.importorskip("awseal")

    key_path = tmp_path / "publisher.key"
    awseal.keygen(key_path)
    env = encrypt_artifact(
        b"sealed-zero-knowledge-payload",
        filename="sealed.txt",
        seal=True,
        key_path=key_path,
    )
    assert env.sealed is True
    assert b"sealed-zero-knowledge-payload" not in env.ciphertext
    dec = decrypt_artifact(env.ciphertext, env.key_b64url, expected_artifact_id=env.artifact_id)
    assert dec.sealed is True
    assert dec.seal is not None


def test_awdit_receipt_is_hash_chained_and_leaks_zero_plaintext_or_key(tmp_path: Path):
    pytest.importorskip("cryptography")
    awdit = pytest.importorskip("awdit")

    secret_text = b"PRIVATE-MEDICAL-OR-FINANCIAL-RECORD"
    env = encrypt_artifact(secret_text, filename="private-tax-return.pdf")
    audit_log = tmp_path / "artifacts.awdit.jsonl"
    record_awdit_receipt(env, audit_log_path=audit_log)

    raw_log = audit_log.read_text(encoding="utf-8")
    assert "PRIVATE-MEDICAL-OR-FINANCIAL-RECORD" not in raw_log
    assert "private-tax-return.pdf" not in raw_log
    assert env.key_b64url not in raw_log
    assert env.artifact_id in raw_log

    report = awdit.verify(audit_log)
    assert report.ok is True
    assert report.count == 1


def test_five_brick_governed_publish_awiam_awnboard_awseal_awshare_awdit(tmp_path: Path):
    pytest.importorskip("cryptography")
    awdit = pytest.importorskip("awdit")
    awiam = pytest.importorskip("awiam")
    awnboard = pytest.importorskip("awnboard")
    awseal = pytest.importorskip("awseal")

    # 1. awiam identity + session
    directory = awiam.Directory(tmp_path / "iam.json")
    directory.put(awiam.Subject(id="david", display="David", email="david@aitherium.com"))
    sessions = awiam.Sessions(directory)
    tok = sessions.issue("david")
    assert tok is not None

    # 2. awnboard gate requiring a passphrase rung
    salt = "artifact-vault-salt-01"
    passcode_req = awnboard.Passcode(awnboard.hash_passcode("open-sesame", salt=salt), salt=salt)
    gate = awnboard.Gate(
        "artifact-vault",
        target="https://artifact.aitherium.com",
        requirements=[passcode_req],
    )

    # 3. awseal key + awdit log
    key_path = tmp_path / "pub.key"
    awseal.keygen(key_path)
    audit_log = tmp_path / "governed.awdit.jsonl"

    # Denied on wrong awnboard passcode
    with pytest.raises(ShareError, match="awnboard gate"):
        publish_governed_encrypted(
            b"secret",
            filename="denied.txt",
            iam_sessions=sessions,
            session_token=tok,
            gate=gate,
            gate_evidence={"passcode": "wrong"},
            upload=False,
        )

    # Allowed when all 5 bricks pass
    res = publish_governed_encrypted(
        b"FIVE-BRICK-ZERO-KNOWLEDGE-DATA",
        filename="five-brick.md",
        mime="text/markdown; charset=utf-8",
        iam_sessions=sessions,
        session_token=tok,
        gate=gate,
        gate_evidence={"passcode": "open-sesame"},
        seal=True,
        key_path=key_path,
        audit_log_path=audit_log,
        upload=False,
    )
    assert res["ok"] is True
    assert res["subject_id"] == "david"
    assert res["sealed"] is True
    assert b"FIVE-BRICK-ZERO-KNOWLEDGE-DATA" not in res["ciphertext"]

    dec = decrypt_artifact(
        res["ciphertext"], res["key_b64url"], expected_artifact_id=res["artifact_id"]
    )
    assert dec.payload == b"FIVE-BRICK-ZERO-KNOWLEDGE-DATA"
    assert dec.sealed is True

    # awdit chain verifies & holds subject_id + artifact_id, ZERO plaintext/key/filename
    raw_audit = audit_log.read_text(encoding="utf-8")
    assert '"subject_id": "david"' in raw_audit or '"subject_id":"david"' in raw_audit
    assert "FIVE-BRICK-ZERO-KNOWLEDGE-DATA" not in raw_audit
    assert "five-brick.md" not in raw_audit
    assert res["key_b64url"] not in raw_audit
    assert awdit.verify(audit_log).ok is True

    # Deactivating subject in awiam immediately blocks publishing
    directory.deactivate("david")
    with pytest.raises(ShareError, match="awiam denied"):
        publish_governed_encrypted(
            b"blocked",
            iam_sessions=sessions,
            session_token=tok,
            gate=gate,
            gate_evidence={"passcode": "open-sesame"},
            upload=False,
        )


def test_six_brick_awrecover_snapshot_encrypt_and_atomic_restore(tmp_path: Path):
    pytest.importorskip("cryptography")
    awdit = pytest.importorskip("awdit")
    awiam = pytest.importorskip("awiam")
    awnboard = pytest.importorskip("awnboard")
    awseal = pytest.importorskip("awseal")
    pytest.importorskip("awrecover")

    src = tmp_path / "workspace"
    src.mkdir()
    (src / "config.yaml").write_text("mode: zero-knowledge\n", encoding="utf-8")
    (src / "sub").mkdir()
    (src / "sub" / "notes.md").write_text("SECRET-WORKSPACE-STATE-42\n", encoding="utf-8")

    snaps = tmp_path / ".snaps"
    directory = awiam.Directory(tmp_path / "iam.json")
    directory.put(awiam.Subject(id="david", display="David"))
    sessions = awiam.Sessions(directory)
    tok = sessions.issue("david")

    salt = "recover-salt-01"
    passcode_req = awnboard.Passcode(awnboard.hash_passcode("vault-pass", salt=salt), salt=salt)
    gate = awnboard.Gate(
        "artifact-vault",
        target="https://artifact.aitherium.com",
        requirements=[passcode_req],
    )
    key_path = tmp_path / "pub.key"
    awseal.keygen(key_path)
    audit_log = tmp_path / "recover.awdit.jsonl"

    res = snapshot_and_publish_encrypted(
        src,
        label="pre-deploy",
        snap_dir=snaps,
        iam_sessions=sessions,
        session_token=tok,
        gate=gate,
        gate_evidence={"passcode": "vault-pass"},
        seal=True,
        key_path=key_path,
        audit_log_path=audit_log,
        upload=False,
    )
    assert res["ok"] is True
    assert res["snapshot_label"] == "pre-deploy"
    assert res["subject_id"] == "david"
    assert res["sealed"] is True
    assert b"SECRET-WORKSPACE-STATE-42" not in res["ciphertext"]
    assert awdit.verify(audit_log).ok is True

    # Atomic restore into an existing directory moves previous state aside to .prev
    dest = tmp_path / "restored"
    dest.mkdir()
    (dest / "stale.txt").write_text("old", encoding="utf-8")
    dec = restore_from_encrypted(
        res["ciphertext"],
        res["key_b64url"],
        dest,
        expected_artifact_id=res["artifact_id"],
    )
    assert dec.sealed is True
    assert (dest / "config.yaml").read_text(encoding="utf-8") == "mode: zero-knowledge\n"
    assert (dest / "sub" / "notes.md").read_text(encoding="utf-8") == "SECRET-WORKSPACE-STATE-42\n"
    assert not (dest / "stale.txt").exists()
    assert (tmp_path / "restored.prev" / "stale.txt").read_text(encoding="utf-8") == "old"
