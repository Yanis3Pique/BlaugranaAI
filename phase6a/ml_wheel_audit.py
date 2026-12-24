"""Read-only integrity and structural audit of the pinned ML wheelhouse.

Does not import or extract wheels, install packages, or contact the network.
Hashes establish identity, not safety of third-party code.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
from pathlib import Path
from zipfile import ZipFile

MAX_WHEEL = 400 * 1024 * 1024
MAX_UNPACKED_WHEEL = 2 * 1024 * 1024 * 1024
MAX_MEMBERS = 100_000
RESERVED = re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\.|$)", re.I)


def reject_link(path: Path, *, directory: bool = False) -> None:
    st = path.lstat()
    if path.is_symlink() or getattr(st, "st_file_attributes", 0) & 0x400:
        raise ValueError(f"Link/reparse point rejected: {path.name}")
    if not (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode)):
        raise ValueError(f"Unexpected file type: {path.name}")


def check_path(name: str) -> str:
    name = name.removesuffix("/")
    parts = name.split("/")
    if not name or any(
        p in ("", ".", "..")
        or p.endswith((" ", "."))
        or any(c in '<>:"\\|?*' or ord(c) < 32 for c in p)
        or RESERVED.match(p)
        for p in parts
    ):
        raise ValueError(f"Unsafe archive member: {name!r}")
    return name.casefold()


def audit_one(path: Path, digest: str) -> tuple[int, list[str]]:
    reject_link(path)
    if path.stat().st_size > MAX_WHEEL:
        raise ValueError(f"Wheel too large: {path.name}")
    with path.open("rb") as file:
        if hashlib.file_digest(file, "sha256").hexdigest() != digest:
            raise ValueError(f"SHA256 mismatch: {path.name}")
        file.seek(0)
        with ZipFile(file) as archive:
            members = archive.infolist()
            if len(members) > MAX_MEMBERS or sum(m.file_size for m in members) > MAX_UNPACKED_WHEEL:
                raise ValueError(f"Archive resource budget exceeded: {path.name}")
            seen = set()
            hooks = []
            for item in members:
                key = check_path(item.filename)
                mode = stat.S_IFMT(item.external_attr >> 16)
                if key in seen or mode not in (0, stat.S_IFREG, stat.S_IFDIR):
                    raise ValueError(f"Duplicate or special archive member: {item.filename!r}")
                if item.flag_bits & 1:
                    raise ValueError(f"Encrypted member: {item.filename!r}")
                seen.add(key)
                base = key.rsplit("/", 1)[-1]
                if base.endswith(".pth") or base in ("sitecustomize.py", "usercustomize.py"):
                    hooks.append(item.filename)
    return len(members), hooks


def audit(wheelhouse: Path, manifest: dict[str, str]) -> None:
    reject_link(wheelhouse, directory=True)
    if not manifest or any(
        not re.fullmatch(r"[a-zA-Z0-9_.-]+\.whl", name)
        or not re.fullmatch(r"[0-9a-f]{64}", digest)
        for name, digest in manifest.items()
    ):
        raise ValueError("Malformed manifest")
    if len({n.casefold() for n in manifest}) != len(manifest):
        raise ValueError("Manifest names collide on Windows")
    actual = {p.name for p in wheelhouse.iterdir()}
    if actual != set(manifest):
        raise ValueError(f"Missing wheels: {sorted(set(manifest)-actual)}; unexpected: {sorted(actual-set(manifest))}")
    total = 0
    hooks_all = []
    for name, digest in sorted(manifest.items()):
        members, hooks = audit_one(wheelhouse / name, digest)
        print(f"[PASS] {name}: SHA256, {members} members")
        total += members
        hooks_all.extend((name, hook) for hook in hooks)
    for name, hook in hooks_all:
        print(f"[REVIEW] Startup hook in {name}: {hook!r}")
    print(f"PHASE 6A WHEEL AUDIT PASS: {len(manifest)} wheels, {total} members, {len(hooks_all)} startup-hook candidates.")
    print("No files extracted, no package code executed. No malware or vulnerability guarantee.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheelhouse", type=Path)
    args = parser.parse_args()
    try:
        manifest = json.loads(Path(__file__).with_name("ml-wheel-manifest.json").read_text(encoding="utf-8"))
        audit(args.wheelhouse, manifest)
    except (OSError, ValueError, RuntimeError, TypeError, AttributeError) as error:
        print(f"PHASE 6A WHEEL AUDIT FAIL: {error}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
