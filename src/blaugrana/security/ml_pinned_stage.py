"""Offline, read-only source verification and wheel staging for the ML probe."""
from __future__ import annotations

import hashlib
import json
import math
import re
import stat
import struct
import zipfile
from pathlib import Path

MIB = 1024 * 1024
MANIFEST_SHA = "56f92477d9fea1616d5d892426c1a9632470474458648ea10ebd826b1ea34752"
MODEL_SHA = "ae1e99fcefd534ed978cdeb8326f08030c96e28b7a81ffcbc98a857c84d14be1"
DIM = 384
N_VECTORS = 3
MAX_FILES = 40000
MAX_TOTAL = 2 * 1024 * MIB
MAX_WHEEL = 400 * MIB
MAX_MEMBER = 768 * MIB
MAX_MODEL = 100_000_000
RESERVED = re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\.|$)", re.I)


def ordinary(path, directory=False):
    st = path.lstat()
    if path.is_symlink() or getattr(st, "st_file_attributes", 0) & 0x400:
        raise RuntimeError(f"Reparse point rejected: {path.name}")
    if not (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode)):
        raise RuntimeError(f"Unexpected file type: {path.name}")
    if not directory and st.st_nlink != 1:
        raise RuntimeError(f"Hard-linked file rejected: {path.name}")
    return st


def safe_parts(name):
    parts = name.removesuffix("/").split("/")
    if any(not p or p in (".", "..") or p.endswith((" ", "."))
           or any(c in '<>:"\\|?*' or ord(c) < 32 for c in p)
           or RESERVED.match(p) for p in parts):
        raise RuntimeError(f"Unsafe wheel path: {name!r}")
    return parts


def install_parts(parts):
    """Map wheel root/purelib/platlib; omit data, scripts, headers and startup hooks."""
    if parts[0].lower().endswith(".data"):
        if len(parts) < 3 or parts[1] not in ("purelib", "platlib"):
            return None
        parts = parts[2:]
    base = parts[-1].lower()
    if (base.endswith((".pth", ".pyc", ".pyo", ".exe", ".bat", ".cmd", ".ps1"))
            or base in ("sitecustomize.py", "usercustomize.py")
            or "__pycache__" in parts):
        return None
    return parts


def read_manifest(path):
    if ordinary(path).st_size > 32768:
        raise RuntimeError("Manifest exceeds size limit")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != MANIFEST_SHA:
        raise RuntimeError("Phase 6A manifest SHA256 mismatch")
    manifest = json.loads(data)
    if len(manifest) != 48 or any(
        not re.fullmatch(r"[a-zA-Z0-9_.-]+\.whl", name)
        or not re.fullmatch(r"[a-f0-9]{64}", digest)
        for name, digest in manifest.items()
    ):
        raise RuntimeError("Unexpected wheel manifest")
    return manifest


def stage_wheels(wheelhouse, manifest, dest):
    """Re-extract exact verified archives; never import staged-packages in the parent."""
    ordinary(wheelhouse, True)
    if {p.name for p in wheelhouse.iterdir()} != set(manifest):
        raise RuntimeError("Wheelhouse contains missing or unexpected entries")
    dest.mkdir()
    installed = set()
    total = count = skipped = 0
    for name, expected in sorted(manifest.items()):
        source = wheelhouse / name
        if ordinary(source).st_size > MAX_WHEEL:
            raise RuntimeError("Wheel size limit exceeded")
        with source.open("rb") as file:
            if hashlib.file_digest(file, "sha256").hexdigest() != expected:
                raise RuntimeError(f"Wheel SHA256 mismatch: {name}")
            file.seek(0)
            with zipfile.ZipFile(file) as archive:
                members = archive.infolist()
                if len(members) > MAX_FILES or sum(m.file_size for m in members) > MAX_TOTAL:
                    raise RuntimeError("Wheel resource budget exceeded")
                seen = set()
                for member in members:
                    parts = safe_parts(member.filename)
                    original_key = "/".join(parts).casefold()
                    mode = stat.S_IFMT(member.external_attr >> 16)
                    if original_key in seen or mode not in (0, stat.S_IFREG, stat.S_IFDIR) or member.flag_bits & 1:
                        raise RuntimeError("Duplicate, encrypted or special wheel member")
                    seen.add(original_key)
                    if member.is_dir():
                        continue
                    mapped = install_parts(parts)
                    if mapped is None:
                        skipped += 1
                        continue
                    key = "/".join(mapped).casefold()
                    if key in installed:
                        raise RuntimeError(f"Cross-wheel file collision: {key}")
                    installed.add(key)
                    count += 1
                    total += member.file_size
                    if count > MAX_FILES or total > MAX_TOTAL or member.file_size > MAX_MEMBER:
                        raise RuntimeError("Total staging budget exceeded")
                    output = dest.joinpath(*mapped)
                    output.parent.mkdir(parents=True, exist_ok=True)
                    copied = 0
                    with archive.open(member) as reader, output.open("xb") as writer:
                        while chunk := reader.read(1024 * 1024):
                            copied += len(chunk)
                            if copied > member.file_size:
                                raise RuntimeError("Unexpected decompressed size")
                            writer.write(chunk)
                    if copied != member.file_size:
                        raise RuntimeError("Truncated wheel member")
    print(f"[PASS] Staged {count} files from {len(manifest)} hash-pinned wheels ({total/MIB:.1f} MiB); skipped {skipped} non-runtime/startup files", flush=True)


def stage_model(source, dest):
    ordinary(source.parent, True)
    st = ordinary(source)
    if not 0 < st.st_size <= MAX_MODEL:
        raise RuntimeError("Model size limit exceeded")
    digest = hashlib.sha256()
    count = 0
    with source.open("rb") as reader, dest.open("xb") as writer:
        while chunk := reader.read(MIB):
            count += len(chunk)
            if count > MAX_MODEL:
                raise RuntimeError("Model size changed")
            digest.update(chunk)
            writer.write(chunk)
    if count != st.st_size or digest.hexdigest() != MODEL_SHA:
        raise RuntimeError("Pinned model SHA256 mismatch")
    print(f"[PASS] Pinned model.safetensors staged ({count/MIB:.1f} MiB)", flush=True)


def validate_embeddings(data):
    """Fixed little-endian float32 protocol. No pickle, NumPy or model imports."""
    if len(data) != N_VECTORS * DIM * 4:
        raise RuntimeError("Unexpected embedding byte length")
    values = struct.unpack(f"<{N_VECTORS * DIM}f", data)
    vectors = [values[i*DIM:(i+1)*DIM] for i in range(N_VECTORS)]
    for v in vectors:
        if not all(math.isfinite(x) for x in v):
            raise RuntimeError("Nonfinite embedding")
        norm = math.sqrt(math.fsum(x*x for x in v))
        if abs(norm - 1.0) > 1e-4:
            raise RuntimeError("Embedding norm is not one")
    repeat = math.sqrt(math.fsum((a-b)**2 for a,b in zip(vectors[0],vectors[2])))
    difference = math.sqrt(math.fsum((a-b)**2 for a,b in zip(vectors[0],vectors[1])))
    if repeat > 1e-4 or difference < 0.02:
        raise RuntimeError("Synthetic repeatability or distinctness check failed")
    return repeat, difference
