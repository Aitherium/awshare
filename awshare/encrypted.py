"""Zero-knowledge client-side encrypted artifacts for awshare + artifact.aitherium.com.

Composes four Aither World bricks cleanly:
  - awseal   : Ed25519 provenance signed INSIDE the plaintext envelope before encryption
  - awshare  : SHA-256 content addressing + verified retrieval
  - awdit    : tamper-evident hash-chained audit receipt logging ONLY opaque
               {artifact_id, ciphertext_sha256, ciphertext_bytes, sealed} — NEVER
               plaintext, filename, or decryption key
  - WebCrypto: binary wire format ``AWENC1`` (6B magic + 12B nonce + AES-256-GCM
               ciphertext+tag) so browsers decrypt natively via ``crypto.subtle``
               using the key carried strictly in the URL ``#k=<base64url>`` fragment
               (which browsers never send to servers, proxies, or Cloudflare logs).
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from .store import ShareError, VerificationFailedError

MAGIC = b"AWENC1"
NONCE_LEN = 12
KEY_LEN = 32
DEFAULT_VAULT_URL = "https://artifact.aitherium.com"


def _require_aesgcm():
    """Import AESGCM lazily so `import awshare` remains strictly stdlib-only."""
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: PLC0415
    except ImportError as exc:
        raise ShareError(
            "encrypted artifacts require the `cryptography` package "
            "(pip install 'awshare[encrypted]')"
        ) from exc
    return AESGCM


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


@dataclass(frozen=True)
class EncryptedEnvelope:
    """Ciphertext + client-held key (never transmit ``key_b64url`` to the server)."""

    artifact_id: str  # sha256 hex of ciphertext bytes
    ciphertext: bytes
    key_b64url: str
    sealed: bool
    plaintext_sha256: str

    def share_url(self, base_url: str = DEFAULT_VAULT_URL) -> str:
        return f"{base_url.rstrip('/')}/v/{self.artifact_id}#k={self.key_b64url}"


@dataclass(frozen=True)
class DecryptedArtifact:
    filename: str
    mime: str
    payload: bytes
    created_at: str
    sealed: bool
    seal: Optional[Dict[str, Any]]
    meta: Dict[str, Any]
    plaintext_sha256: str


def encrypt_artifact(
    payload: bytes,
    *,
    filename: str = "artifact.bin",
    mime: str = "application/octet-stream",
    key: Optional[bytes] = None,
    seal: bool = False,
    key_path: Optional[Path] = None,
    meta: Optional[Dict[str, Any]] = None,
) -> EncryptedEnvelope:
    """Encrypt bytes client-side into an ``AWENC1`` AES-256-GCM envelope.

    When ``seal=True``, embeds an ``awseal`` Ed25519 signature over the plaintext
    digest inside the encrypted JSON envelope so provenance is verified after
    decryption without exposing signer or filename to storage.
    """
    if not isinstance(payload, (bytes, bytearray)):
        raise ShareError("payload must be bytes")
    aesgcm_cls = _require_aesgcm()
    raw = bytes(payload)
    key_bytes = key if key is not None else os.urandom(KEY_LEN)
    if len(key_bytes) != KEY_LEN:
        raise ShareError(f"AES-256-GCM key must be {KEY_LEN} bytes, got {len(key_bytes)}")

    plaintext_sha256 = hashlib.sha256(raw).hexdigest()
    seal_doc: Optional[Dict[str, Any]] = None
    if seal:
        try:
            import awseal
        except ImportError as exc:
            raise ShareError("seal=True requires the `awseal` package") from exc
        if hasattr(awseal, "sign_bytes"):
            s = awseal.sign_bytes(raw, key_path=key_path, subject=filename)
            seal_doc = s.to_dict() if hasattr(s, "to_dict") else dict(s)
        else:
            # Fallback for directory-only awseal versions: sign a temp dir containing the file
            import tempfile
            with tempfile.TemporaryDirectory() as td:
                td_p = Path(td)
                (td_p / Path(filename).name).write_bytes(raw)
                s = awseal.sign(td_p, key_path=key_path, subject=Path(filename).name)
                seal_doc = s.to_dict() if hasattr(s, "to_dict") else dict(s)

    inner = {
        "v": 1,
        "filename": Path(filename).name or "artifact.bin",
        "mime": mime or "application/octet-stream",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "plaintext_sha256": plaintext_sha256,
        "sealed": bool(seal_doc),
        "seal": seal_doc,
        "meta": dict(meta or {}),
        "payload_b64": base64.b64encode(raw).decode("ascii"),
    }
    inner_bytes = json.dumps(inner, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    nonce = os.urandom(NONCE_LEN)
    ct = aesgcm_cls(key_bytes).encrypt(nonce, inner_bytes, MAGIC)
    wire = MAGIC + nonce + ct
    artifact_id = hashlib.sha256(wire).hexdigest()
    return EncryptedEnvelope(
        artifact_id=artifact_id,
        ciphertext=wire,
        key_b64url=_b64url_encode(key_bytes),
        sealed=bool(seal_doc),
        plaintext_sha256=plaintext_sha256,
    )


def _verify_embedded_seal(
    seal_doc: Any,
    filename: str,
    raw: bytes,
    *,
    expect_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify an embedded awseal document over `raw` fail-closed."""
    if not isinstance(seal_doc, dict):
        raise VerificationFailedError("artifact carries no valid embedded seal")
    try:
        import awseal  # noqa: PLC0415
    except ImportError as exc:
        raise ShareError(
            "verifying an embedded seal requires the `awseal` package"
        ) from exc
    import tempfile  # noqa: PLC0415

    safe_name = Path(filename).name or "artifact.bin"
    with tempfile.TemporaryDirectory(prefix="awshare-enc-seal-") as td:
        td_p = Path(td)
        (td_p / safe_name).write_bytes(raw)
        seal_name = getattr(awseal, "SEAL_NAME", "awseal.json")
        (td_p / seal_name).write_text(
            json.dumps(seal_doc, sort_keys=True), encoding="utf-8"
        )
        try:
            verdict = awseal.verify(td_p, expect_key=expect_key)
        except Exception as exc:  # noqa: BLE001
            raise VerificationFailedError(
                f"embedded seal verification failed: {type(exc).__name__}: {exc}"
            ) from exc
    if not verdict.get("ok"):
        raise VerificationFailedError(
            f"embedded seal failed verification: {verdict}"
        )
    return verdict


def decrypt_artifact(
    ciphertext: bytes,
    key_b64url: str,
    *,
    expected_artifact_id: Optional[str] = None,
    expect_key: Optional[str] = None,
    verify_seal: bool = False,
) -> DecryptedArtifact:
    """Verify ciphertext digest, decrypt ``AWENC1`` envelope, and validate plaintext digest.

    When ``expect_key`` is provided or ``verify_seal=True``, verifies the embedded
    ``awseal`` signature fail-closed (refusing unsealed artifacts or wrong signers).
    """
    aesgcm_cls = _require_aesgcm()
    if not ciphertext.startswith(MAGIC) or len(ciphertext) < len(MAGIC) + NONCE_LEN + 16:
        raise VerificationFailedError("not a valid AWENC1 encrypted artifact")
    actual_id = hashlib.sha256(ciphertext).hexdigest()
    if expected_artifact_id and actual_id != expected_artifact_id.lower():
        raise VerificationFailedError(
            f"ciphertext digest mismatch: expected {expected_artifact_id}, got {actual_id}"
        )
    try:
        key_bytes = _b64url_decode(key_b64url.strip())
    except Exception as exc:
        raise VerificationFailedError("invalid decryption key encoding") from exc
    if len(key_bytes) != KEY_LEN:
        raise VerificationFailedError("invalid decryption key length")
    nonce = ciphertext[len(MAGIC) : len(MAGIC) + NONCE_LEN]
    body = ciphertext[len(MAGIC) + NONCE_LEN :]
    try:
        inner_bytes = aesgcm_cls(key_bytes).decrypt(nonce, body, MAGIC)
    except Exception as exc:
        raise VerificationFailedError(
            "AES-256-GCM decryption failed (wrong key or tampered ciphertext)"
        ) from exc

    doc = json.loads(inner_bytes.decode("utf-8"))
    raw = base64.b64decode(doc["payload_b64"])
    actual_plain = hashlib.sha256(raw).hexdigest()
    expected_plain = str(doc.get("plaintext_sha256") or "")
    if expected_plain and actual_plain != expected_plain:
        raise VerificationFailedError("inner plaintext sha256 mismatch")

    filename = str(doc.get("filename") or "artifact.bin")
    is_sealed = bool(doc.get("sealed"))
    seal_doc = doc.get("seal")
    if expect_key is not None or verify_seal:
        if not is_sealed or not seal_doc:
            raise VerificationFailedError(
                "artifact is unsealed; refusing because seal verification was requested"
            )
        _verify_embedded_seal(seal_doc, filename, raw, expect_key=expect_key)

    return DecryptedArtifact(
        filename=filename,
        mime=str(doc.get("mime") or "application/octet-stream"),
        payload=raw,
        created_at=str(doc.get("created_at") or ""),
        sealed=is_sealed,
        seal=seal_doc,
        meta=dict(doc.get("meta") or {}),
        plaintext_sha256=actual_plain,
    )


def record_awdit_receipt(
    envelope: EncryptedEnvelope,
    *,
    audit_log_path: Path,
    vault_url: str = DEFAULT_VAULT_URL,
    subject_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Append an opaque zero-knowledge receipt to an ``awdit`` hash-chained log.

    NEVER writes plaintext, filename, or decryption key to the audit log.
    """
    try:
        import awdit
    except ImportError as exc:
        raise ShareError("awdit package is required for audit receipts") from exc
    fields: Dict[str, Any] = {
        "artifact_id": envelope.artifact_id,
        "ciphertext_sha256": envelope.artifact_id,
        "ciphertext_bytes": len(envelope.ciphertext),
        "sealed": envelope.sealed,
        "vault": vault_url.rstrip("/"),
    }
    if subject_id:
        fields["subject_id"] = subject_id
    return awdit.append(audit_log_path, "artifact.encrypted.publish", **fields)


def publish_governed_encrypted(
    payload: bytes,
    *,
    filename: str = "artifact.bin",
    mime: str = "application/octet-stream",
    iam_sessions: Any = None,
    session_token: Optional[str] = None,
    gate: Any = None,
    gate_evidence: Optional[Dict[str, Any]] = None,
    seal: bool = False,
    key_path: Optional[Path] = None,
    audit_log_path: Optional[Path] = None,
    vault_url: str = DEFAULT_VAULT_URL,
    publish_token: Optional[str] = None,
    upload: bool = True,
    meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Full 5-brick zero-knowledge artifact pipeline:
    ``awiam`` (caller identity) -> ``awnboard`` (admission gate) -> ``awseal``
    (Ed25519 provenance inside envelope) -> ``awshare`` (AES-256-GCM ``AWENC1``)
    -> ``awdit`` (opaque hash-chained receipt, zero plaintext/key).
    """
    subject_id: Optional[str] = None
    if iam_sessions is not None:
        res = iam_sessions.resolve(session_token or "")
        if not res:
            raise ShareError(f"awiam denied caller: {res.reason}")
        subject_id = res.subject_id

    if gate is not None:
        ev = dict(gate_evidence or {})
        if subject_id and "as" not in ev:
            ev["as"] = subject_id
        admission = gate.admit(ev)
        if not admission.admitted:
            raise ShareError(f"awnboard gate '{admission.gate}' denied: {admission.message()}")
        subject_id = subject_id or admission.subject or None

    env = encrypt_artifact(
        payload,
        filename=filename,
        mime=mime,
        seal=seal,
        key_path=key_path,
        meta=meta,
    )

    if upload:
        out = upload_encrypted(
            env,
            vault_url=vault_url,
            publish_token=publish_token,
            audit_log_path=None,
        )
    else:
        out = {
            "ok": True,
            "uploaded": False,
            "artifact_id": env.artifact_id,
            "ciphertext_bytes": len(env.ciphertext),
            "sealed": env.sealed,
            "share_url": env.share_url(vault_url),
        }

    if audit_log_path is not None:
        record_awdit_receipt(
            env,
            audit_log_path=audit_log_path,
            vault_url=vault_url,
            subject_id=subject_id,
        )

    out["subject_id"] = subject_id
    out["ciphertext"] = env.ciphertext
    out["key_b64url"] = env.key_b64url
    return out


def snapshot_and_publish_encrypted(
    source_dir: Path,
    *,
    label: str,
    snap_dir: Path,
    iam_sessions: Any = None,
    session_token: Optional[str] = None,
    gate: Any = None,
    gate_evidence: Optional[Dict[str, Any]] = None,
    seal: bool = False,
    key_path: Optional[Path] = None,
    audit_log_path: Optional[Path] = None,
    vault_url: str = DEFAULT_VAULT_URL,
    publish_token: Optional[str] = None,
    upload: bool = True,
) -> Dict[str, Any]:
    """Full 6-brick zero-knowledge snapshot pipeline:
    ``awrecover`` (labelled snapshot + verify restore before upload) ->
    ``awiam`` -> ``awnboard`` -> ``awseal`` -> ``awshare`` (``AWENC1`` AES-256-GCM) -> ``awdit``.
    """
    try:
        import awrecover
    except ImportError as exc:
        raise ShareError("awrecover package is required for snapshot_and_publish_encrypted") from exc

    src = Path(source_dir)
    snaps = Path(snap_dir)
    snap = awrecover.snapshot(src, snaps, label, seal=seal, key_path=key_path)
    # Rule 1 of awrecover: a backup nobody has restored is a hypothesis.
    awrecover.verify(snaps, label)

    archive_path: Optional[Path] = None
    for attr in ("archive", "archive_path", "bundle_path"):
        val = getattr(snap, attr, None)
        if val and Path(val).is_file():
            archive_path = Path(val)
            break
    if archive_path is None:
        matches = sorted(snaps.rglob(f"*{label}*.tar.gz")) or sorted(snaps.rglob("*.tar.gz"))
        if not matches:
            raise ShareError(f"awrecover snapshot archive for label {label!r} not found in {snaps}")
        archive_path = matches[-1]

    raw_tar = archive_path.read_bytes()
    out = publish_governed_encrypted(
        raw_tar,
        filename=f"{label}.tar.gz",
        mime="application/gzip",
        iam_sessions=iam_sessions,
        session_token=session_token,
        gate=gate,
        gate_evidence=gate_evidence,
        seal=seal,
        key_path=key_path,
        audit_log_path=audit_log_path,
        vault_url=vault_url,
        publish_token=publish_token,
        upload=upload,
        meta={"snapshot_label": label, "format": "awrecover-tar-gz"},
    )
    out["snapshot_label"] = label
    out["snapshot_archive"] = str(archive_path)
    return out


def restore_from_encrypted(
    ciphertext: bytes,
    key_b64url: str,
    dest_dir: Path,
    *,
    expected_artifact_id: Optional[str] = None,
    expect_key: Optional[str] = None,
    verify_seal: bool = False,
    max_expanded: int = 32 * 1024 * 1024 * 1024,
) -> DecryptedArtifact:
    """Decrypt an ``AWENC1`` snapshot archive and atomically swap it into ``dest_dir``.

    Preserves awrecover's atomic swap guarantee: stages + unpacks into a sibling
    temp directory first, refuses non-regular archive members and zip bombs,
    moves any existing ``dest_dir`` aside to ``.prev`` rather than deleting it,
    then atomically renames the verified tree into place (rolling back ``.prev``
    if the final rename fails).
    """
    import io
    import shutil
    import tarfile
    import tempfile

    from .store import atomic_write, safe_member_path

    dec = decrypt_artifact(
        ciphertext,
        key_b64url,
        expected_artifact_id=expected_artifact_id,
        expect_key=expect_key,
        verify_seal=verify_seal,
    )
    dest = Path(dest_dir)
    dest.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=f".{dest.name}.stage-", dir=str(dest.parent)))
    backup: Optional[Path] = None
    moved_dest = False
    try:
        with tarfile.open(fileobj=io.BytesIO(dec.payload), mode="r:gz") as tf:
            members = tf.getmembers()
            total = 0
            regular: list[tarfile.TarInfo] = []
            for member in members:
                if member.isdir():
                    continue
                if not member.isfile():
                    raise ShareError(
                        f"refusing non-regular archive member {member.name!r} "
                        f"({'symlink' if member.issym() or member.islnk() else 'special'})"
                    )
                if member.size < 0:
                    raise ShareError(f"refusing negative member size for {member.name!r}")
                total += member.size
                if total > max_expanded:
                    raise ShareError(f"archive expands past {max_expanded} bytes — refusing")
                safe_member_path(stage, member.name)
                regular.append(member)
            for member in regular:
                target = safe_member_path(stage, member.name)
                src_f = tf.extractfile(member)
                if src_f is None:
                    raise ShareError(f"cannot read member {member.name!r}")
                atomic_write(target, src_f.read())
        if dest.exists():
            backup = dest.with_name(f"{dest.name}.prev")
            if backup.exists():
                shutil.rmtree(backup)
            dest.rename(backup)
            moved_dest = True
        stage.rename(dest)
    except Exception:
        shutil.rmtree(stage, ignore_errors=True)
        if moved_dest and backup is not None and backup.exists() and not dest.exists():
            with contextlib.suppress(OSError):
                backup.rename(dest)
        raise
    return dec


def upload_encrypted(
    envelope: EncryptedEnvelope,
    *,
    vault_url: str = DEFAULT_VAULT_URL,
    publish_token: Optional[str] = None,
    timeout_s: float = 30.0,
    audit_log_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Upload opaque ciphertext to ``artifact.aitherium.com`` (never sends the key)."""
    token = (publish_token or os.environ.get("ARTIFACT_PUBLISH_TOKEN") or "").strip()
    if not token:
        raise ShareError("ARTIFACT_PUBLISH_TOKEN is required to upload to artifact vault")
    url = f"{vault_url.rstrip('/')}/api/v1/blobs/{envelope.artifact_id}"
    req = urllib.request.Request(
        url,
        data=envelope.ciphertext,
        method="PUT",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/octet-stream",
            "User-Agent": "awshare-vault/1.0",
            "X-Ciphertext-Sha256": envelope.artifact_id,
            "X-Sealed": "1" if envelope.sealed else "0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:300]
        raise ShareError(f"artifact upload failed HTTP {exc.code}: {detail}") from exc

    if audit_log_path is not None:
        record_awdit_receipt(envelope, audit_log_path=audit_log_path, vault_url=vault_url)

    return {
        "ok": True,
        "artifact_id": envelope.artifact_id,
        "ciphertext_bytes": len(envelope.ciphertext),
        "sealed": envelope.sealed,
        "share_url": envelope.share_url(vault_url),
        "blob_url": f"{vault_url.rstrip('/')}/blobs/{envelope.artifact_id[:2]}/{envelope.artifact_id}.enc",
        "remote": body,
    }
