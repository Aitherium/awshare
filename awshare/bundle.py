"""Publish a directory as one fetchable artifact, and fetch it back verified.

A bundle is a tar.gz plus a small JSON manifest naming its digest, its size and
the files inside it. The manifest is what a consumer fetches first and the only
thing they need to decide whether the archive they are about to open is the one
that was published.

WHY THIS PAIRS WITH awseal RATHER THAN REPLACING IT

They answer different questions and either alone is a half-answer:

    awshare  — are these the bytes that were published?   (integrity)
    awseal   — who published them?                        (provenance)

A digest proves an artifact was not corrupted in transit. It proves nothing
about who produced it, because whoever produced the bytes also produced the
digest. `publish(..., seal=True)` seals first and then bundles, so the seal
travels INSIDE the archive and a consumer can check both from one download.

WHAT IS DELIBERATELY NOT HERE

No upload transport. `publish` writes a bundle to a directory; whether that
directory is a local path, a mounted share, an S3 sync target or a Strata
namespace is the caller's business. Baking one transport in is how a portable
package acquires a dependency on our fleet, and the point of extracting this
was to remove exactly that.
"""

from __future__ import annotations

import contextlib
import gzip
import json
import os
import shutil
import tarfile
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .store import (
    ShareError,
    VerificationFailedError,
    atomic_write,
    digest_file,
    safe_member_path,
)

MANIFEST_VERSION = 1
MANIFEST_SUFFIX = ".awshare.json"
ARCHIVE_SUFFIX = ".tar.gz"

#: Refuse to unpack an archive that expands beyond this without an explicit
#: override. A 1 KB archive that expands to 100 GB is a zip bomb, and "the
#: download was small" is exactly why nobody notices until the disk is full.
DEFAULT_MAX_EXPANDED = 32 * 1024 * 1024 * 1024


def _check_label(label: str) -> str:
    if (not label or "/" in label or "\\" in label or "\x00" in label
            or label in (".", "..") or label.startswith(".")):
        raise ShareError(
            f"refusing bundle name {label!r}: it becomes a filename, so a "
            f"separator, NUL byte, or leading dot could escape out_dir")
    return label


@dataclass
class Manifest:
    version: int
    name: str
    digest: str
    size: int
    files: List[str]
    created: str
    sealed: bool = False
    meta: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version, "name": self.name, "digest": self.digest,
            "size": self.size, "files": self.files, "created": self.created,
            "sealed": self.sealed, "meta": self.meta,
        }


def publish(root: Path, out_dir: Path, *, name: Optional[str] = None,
            seal: bool = False, key_path: Optional[Path] = None,
            meta: Optional[Dict[str, Any]] = None) -> Manifest:
    """Bundle `root` into `out_dir`. Returns the manifest that was written."""
    if not root.is_dir():
        raise ShareError(f"{root} is not a directory")
    label = _check_label(name or root.name)

    if seal:
        # Seal BEFORE archiving so the seal is inside the artifact. Sealing the
        # archive instead would let a consumer verify the tarball and still not
        # know whether its CONTENTS match what the publisher signed.
        try:
            import awseal
        except ImportError as exc:
            raise ShareError(
                "seal=True needs the `awseal` package. Refusing to publish an "
                "UNSEALED bundle under a request to seal it — that would be a "
                "silent downgrade of exactly the property being asked for"
            ) from exc
        s = awseal.sign(root, key_path=key_path, subject=label)
        awseal.write(s, root)

    out_dir.mkdir(parents=True, exist_ok=True)
    archive = out_dir / f"{label}{ARCHIVE_SUFFIX}"

    files: List[str] = []
    # `filter` normalises ownership and timestamps, and GzipFile(mtime=0)
    # normalises the gzip header timestamp. Without both, two builds of
    # identical content produce different bytes — and a content-addressed store
    # then treats them as different artifacts.
    def _norm(ti: tarfile.TarInfo) -> tarfile.TarInfo:
        ti.uid = ti.gid = 0
        ti.uname = ti.gname = ""
        ti.mtime = 0
        return ti

    fd, tmp_archive = tempfile.mkstemp(dir=str(out_dir), prefix=f".{label}-")
    try:
        with os.fdopen(fd, "wb") as raw_fh:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=0) as gz_fh:
                with tarfile.open(fileobj=gz_fh, mode="w") as tf:
                    for p in sorted(root.rglob("*"), key=lambda x: x.relative_to(root).as_posix()):
                        if p.is_symlink() or not p.is_file():
                            continue
                        rel = p.relative_to(root).as_posix()
                        files.append(rel)
                        tf.add(p, arcname=rel, filter=_norm)
            raw_fh.flush()
            os.fsync(raw_fh.fileno())
        if not files:
            raise ShareError(f"{root} contains no files — refusing to publish an "
                             f"empty bundle, which fetches and verifies perfectly "
                             f"while containing nothing")
        os.replace(tmp_archive, archive)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_archive)
        raise

    manifest = Manifest(
        version=MANIFEST_VERSION, name=label, digest=digest_file(archive),
        size=archive.stat().st_size, files=files,
        created=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        sealed=bool(seal), meta=dict(meta or {}),
    )
    atomic_write(out_dir / f"{label}{MANIFEST_SUFFIX}",
                 json.dumps(manifest.to_dict(), indent=2,
                            sort_keys=True).encode("utf-8"))
    return manifest


def load_manifest(path: Path) -> Manifest:
    """Read a manifest, refusing any shape this version does not fully know."""
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ShareError(f"cannot read manifest {path}: {exc}") from exc
    if d.get("version") != MANIFEST_VERSION:
        raise ShareError(
            f"{path} is manifest version {d.get('version')!r}, this is "
            f"{MANIFEST_VERSION}. Refusing rather than guessing at a shape whose "
            f"fields may not mean what they appear to")
    for req in ("name", "digest", "size", "files", "created"):
        if req not in d:
            raise ShareError(f"{path} is missing required field {req!r}")
    if not d["files"]:
        raise ShareError(f"{path} lists no files — refusing")
    _check_label(str(d["name"]))
    return Manifest(version=d["version"], name=d["name"], digest=d["digest"],
                    size=int(d["size"]), files=list(d["files"]),
                    created=d["created"], sealed=bool(d.get("sealed")),
                    meta=d.get("meta") or {})


def fetch(manifest_path: Path, dest: Path, *,
          archive_path: Optional[Path] = None,
          expect_key: Optional[str] = None,
          max_expanded: int = DEFAULT_MAX_EXPANDED) -> Dict[str, Any]:
    """Fetch and unpack a bundle, verifying before anything is written.

    Order is the whole design: digest first, expansion budget second, member
    paths and manifest agreement third, seal verification fourth, and only
    then any bytes on disk in `dest`. Each check exists because the one before
    it cannot see the next failure.
    """
    manifest = load_manifest(manifest_path)
    archive = archive_path or manifest_path.with_name(
        manifest.name + ARCHIVE_SUFFIX)
    if not archive.is_file():
        raise ShareError(f"archive {archive} not found beside its manifest")

    got = digest_file(archive)
    if got != manifest.digest:
        raise VerificationFailedError(
            f"digest mismatch: manifest says {manifest.digest[:16]}…, archive "
            f"is {got[:16]}…. Refusing to unpack — this is the check, and "
            f"unpacking first to 'see what is in there' defeats it")

    need_seal = manifest.sealed or expect_key is not None
    awseal_mod = None
    if need_seal:
        try:
            import awseal as awseal_mod
        except ImportError as exc:
            raise ShareError(
                "this bundle is sealed but `awseal` is not installed, so its "
                "provenance cannot be checked. Reporting it as fetched-and-fine "
                "would discard the property it was published with"
            ) from exc

    with tarfile.open(archive, "r:gz") as tf:
        members = tf.getmembers()
        file_members: List[tarfile.TarInfo] = []
        seen_names: set[str] = set()
        total = 0
        for m in members:
            if m.isdir():
                continue
            if not m.isfile():
                # Symlinks, devices, fifos. A symlink inside an archive is the
                # classic escape: it passes every path check as a NAME and
                # points anywhere once created.
                raise ShareError(
                    f"refusing non-regular archive member {m.name!r} "
                    f"({'symlink' if m.issym() or m.islnk() else 'special'})")
            if m.size < 0:
                raise ShareError(f"refusing member {m.name!r} with negative size {m.size}")
            total += m.size
            if total > max_expanded:
                raise ShareError(
                    f"archive expands past {max_expanded} bytes — refusing. A "
                    f"small download that expands without bound fills the disk "
                    f"long before anyone reads a log line")
            # Validate containment against dest BEFORE creating dest or writing a byte.
            safe_member_path(dest, m.name)
            if m.name in seen_names:
                raise VerificationFailedError(
                    f"archive contains duplicate member {m.name!r} — refusing")
            seen_names.add(m.name)
            file_members.append(m)

        missing = sorted(set(manifest.files) - seen_names)
        extra = sorted(seen_names - set(manifest.files))
        if missing or extra:
            raise VerificationFailedError(
                f"archive contents disagree with the manifest "
                f"(missing={missing[:5]}, unexpected={extra[:5]}). The digest "
                f"matched, so this is a manifest that describes a DIFFERENT set of "
                f"files to the one it names — worse than corruption, because every "
                f"integrity check passes")

        seal_result: Optional[Dict[str, Any]] = None
        if need_seal:
            # Unpack into a sibling staging dir, verify the seal there, and only
            # land verified bytes into `dest` once provenance checks out.
            dest.parent.mkdir(parents=True, exist_ok=True)
            stage = Path(tempfile.mkdtemp(dir=str(dest.parent), prefix=".awshare-stage-"))
            try:
                staged_pairs: List[tuple[Path, Path]] = []
                for m in file_members:
                    stage_target = safe_member_path(stage, m.name)
                    src = tf.extractfile(m)
                    if src is None:
                        raise ShareError(f"cannot read member {m.name!r}")
                    atomic_write(stage_target, src.read())
                    staged_pairs.append((stage_target, safe_member_path(dest, m.name)))
                seal_result = awseal_mod.verify(stage, expect_key=expect_key)
                if not seal_result["ok"]:
                    raise VerificationFailedError(
                        f"bundle failed its SEAL before landing: {seal_result}. The "
                        f"bytes arrived intact and are not from who you expected")
                dest.mkdir(parents=True, exist_ok=True)
                for st_file, final_target in staged_pairs:
                    final_target.parent.mkdir(parents=True, exist_ok=True)
                    os.replace(st_file, final_target)
            finally:
                shutil.rmtree(stage, ignore_errors=True)
        else:
            dest.mkdir(parents=True, exist_ok=True)
            for m in file_members:
                target = safe_member_path(dest, m.name)
                src = tf.extractfile(m)
                if src is None:
                    raise ShareError(f"cannot read member {m.name!r}")
                atomic_write(target, src.read())

    return {"name": manifest.name, "files": len(file_members),
            "sealed": manifest.sealed, "verified": True,
            "seal": seal_result}
