"""Phase 7A: explicit manual desktop wallpaper test on a verified local preview.
No raw image decoder, HTTP, scheduler, elevation or lock-screen manipulation.
"""
from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import hashlib
import os
from pathlib import Path
import re
import sys
import tempfile

from .dataset import directory, identifier, read_regular
from .dataset_review import load_manifest, verified_image
from .ml_classifier import (LOCAL_TEST, CANDIDATE_MARGIN, load_run, find_classifier,
                            load_preview, verify_training_dataset)
from .security import policy
from .security.canonical_bmp import MAX_BMP_BYTES, validate_bmp

MIN_WIDTH = 1600
MIN_HEIGHT = 900
MIN_ASPECT = 1.3
MAX_SAVED = 16
MAX_SAVED_BYTES = 512 * 1024**2
SPI_GETDESKWALLPAPER = 0x0073
SPI_SETDESKWALLPAPER = 0x0014
SPIF_UPDATEINIFILE = 0x0001
SPIF_SENDCHANGE = 0x0002
SYSTEM32_ONLY = 0x00000800


def require(condition, message):
    if not condition:
        raise ValueError(message)


def gates():
    require(not policy.LIVE_NETWORK_ENABLED and not policy.WALLPAPER_ENABLED,
            "Production gates must stay disabled")


def eligible(row):
    return (LOCAL_TEST.fullmatch(row["group"]) is not None
            and row["tier"] == "candidate" and row["margin"] >= CANDIDATE_MARGIN
            and row["width"] >= MIN_WIDTH and row["height"] >= MIN_HEIGHT
            and row["width"] >= MIN_ASPECT * row["height"])


def select_candidate(report, group=None, photo=None):
    """Report must already have passed the hash-bound preview loader."""
    require((group is None) == (photo is None), "Specify both --group and --photo, or neither")
    if group is not None:
        identifier(group)
        require(LOCAL_TEST.fullmatch(group) is not None and type(photo) is int and 1 <= photo <= 8,
                "Invalid explicit local test selection")
        rows = [r for r in report["ranked"] if r["group"] == group and r["photo"] == photo]
        require(len(rows) == 1 and eligible(rows[0]), "That photo is not an eligible local candidate")
        return rows[0]
    for row in report["ranked"]:
        if eligible(row):
            return row
    raise ValueError("No eligible local candidate; leaving wallpaper unchanged")


def load_selection(project, run_id, preview_id, group=None, photo=None):
    gates()
    data = directory(project / "data")
    run = load_run(data / "ml_runs", run_id)
    verify_training_dataset(data / "dataset" / "batches", run, exact=False)
    classifier_id, _ = find_classifier(data / "ml_classifiers", run)
    report = load_preview(data / "ml_previews", preview_id, run, classifier_id)
    require(all(LOCAL_TEST.fullmatch(r["group"]) for r in report["ranked"]),
            "Only explicit local-test preview reports can be used in Phase 7A")
    row = select_candidate(report, group, photo)
    folder = directory(data / "review" / row["group"])
    manifest = load_manifest(folder, ("unlabelled",))
    require(manifest["group"] == row["group"], "Review group changed")
    position = row["photo"] - 1
    require(position < len(manifest["records"]), "Review photo no longer exists")
    actual = manifest["records"][position]
    require(all(actual[k] == row[k] for k in ("bmp_sha256", "width", "height")),
            "Selected review image differs from the frozen preview")
    blob = verified_image(folder, actual)
    return row, blob


def save_canonical(parent, blob, digest):
    """Copy the exact checked BMP, never overwrite a path or accept arbitrary filenames."""
    require(type(digest) is str and re.fullmatch(r"[a-f0-9]{64}", digest),
            "Invalid image digest")
    validate_bmp(blob)
    require(hashlib.sha256(blob).hexdigest() == digest, "Canonical copy hash mismatch")
    parent = directory(parent, create=True)
    total = 0
    count = 0
    path = parent / (digest + ".bmp")
    for entry in parent.iterdir():
        count += 1
        require(count <= MAX_SAVED, "Too many saved wallpaper images")
        require(re.fullmatch(r"[a-f0-9]{64}\.bmp", entry.name) is not None,
                "Unexpected wallpaper store entry")
        existing = read_regular(entry, MAX_BMP_BYTES)
        require(hashlib.sha256(existing).hexdigest() == entry.stem, "Saved wallpaper hash mismatch")
        validate_bmp(existing)
        total += len(existing)
        require(total <= MAX_SAVED_BYTES, "Wallpaper store exceeds byte budget")
    if path.exists():
        require(read_regular(path, MAX_BMP_BYTES) == blob, "Existing wallpaper file mismatch")
        return path
    require(count < MAX_SAVED and total + len(blob) <= MAX_SAVED_BYTES,
            "Wallpaper store budget exhausted")
    fd, tmp = tempfile.mkstemp(prefix=".wallpaper-", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(blob)
            file.flush()
            os.fsync(file.fileno())
        require(not path.exists(), "Wallpaper output appeared concurrently")
        # On Windows rename fails rather than overwriting an existing file.
        os.rename(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    require(read_regular(path, MAX_BMP_BYTES) == blob, "Saved wallpaper copy changed")
    return path


def native_api(project):
    """Only invoked after explicit --apply; standard Windows account and fixed drive."""
    require(os.name == "nt" and ctypes.sizeof(ctypes.c_void_p) == 8,
            "Manual apply requires 64-bit Windows")
    shell = ctypes.WinDLL("shell32.dll", use_last_error=True, winmode=SYSTEM32_ONLY)
    shell.IsUserAnAdmin.argtypes = []
    shell.IsUserAnAdmin.restype = wintypes.BOOL
    require(not shell.IsUserAnAdmin(), "Use a normal non-elevated terminal")
    kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=SYSTEM32_ONLY)
    kernel.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
    kernel.GetDriveTypeW.restype = wintypes.UINT
    anchor = str(project.anchor)
    require(re.fullmatch(r"[A-Za-z]:\\", anchor) is not None
            and kernel.GetDriveTypeW(anchor) == 3, "Project must be on a local fixed drive")
    user = ctypes.WinDLL("user32.dll", use_last_error=True, winmode=SYSTEM32_ONLY)
    spi = user.SystemParametersInfoW
    spi.argtypes = [wintypes.UINT, wintypes.UINT, ctypes.c_void_p, wintypes.UINT]
    spi.restype = wintypes.BOOL
    return spi


def get_wallpaper(spi):
    buffer = ctypes.create_unicode_buffer(260)
    if not spi(SPI_GETDESKWALLPAPER, len(buffer), ctypes.cast(buffer, ctypes.c_void_p), 0):
        raise OSError("Windows could not read current desktop wallpaper")
    return buffer.value


def apply_wallpaper(spi, path):
    """Invoke only the desktop-wallpaper action. No registry or lock-screen API."""
    require(len(str(path)) < 260 and path.suffix == ".bmp", "Unsupported wallpaper path")
    parameter = ctypes.c_wchar_p(str(path))
    if not spi(SPI_SETDESKWALLPAPER, 0, ctypes.cast(parameter, ctypes.c_void_p),
               SPIF_UPDATEINIFILE | SPIF_SENDCHANGE):
        raise ctypes.WinError(ctypes.get_last_error())


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--preview", required=True)
    parser.add_argument("--group")
    parser.add_argument("--photo", type=int, choices=range(1, 9))
    parser.add_argument("--apply", action="store_true",
                        help="Explicitly change desktop background to the selected local test photo")
    args = parser.parse_args(argv)
    gates()
    if args.apply and (args.group is None or args.photo is None):
        parser.error("--apply requires explicit --group and --photo")
    project = directory(Path(__file__).absolute().parents[2])
    # Before any writes, reject non-Windows, elevated or network-drive apply.
    spi = native_api(project) if args.apply else None
    row, blob = load_selection(project, args.run, args.preview, args.group, args.photo)
    print(f"[PASS] Verified frozen local candidate {row['group']} photo {row['photo']:02d}")
    print(f"Dimensions: {row['width']}x{row['height']} | margin {row['margin']:+.4f}")
    print(f"Verified image: {project / 'data' / 'review' / row['group'] / (row['bmp_sha256'] + '.bmp')}")
    if not args.apply:
        print("PHASE 7A DRY RUN PASS — no wallpaper change or file written.")
        return
    previous = get_wallpaper(spi)
    print(f"Previous desktop wallpaper path: {previous!r}")
    parent = project / "data" / "wallpapers"
    dest = parent / (row["bmp_sha256"] + ".bmp")
    require(len(str(dest)) < 260, "Wallpaper destination path exceeds supported length")
    path = save_canonical(parent, blob, row["bmp_sha256"])
    print(f"[PASS] Saved identical canonical BMP: {path}")
    # Recheck the validated copy immediately before handing it to Windows.
    require(read_regular(path, MAX_BMP_BYTES) == blob, "Wallpaper copy changed before apply")
    apply_wallpaper(spi, path)
    print("[PASS] Windows accepted the desktop wallpaper change.")
    try:
        observed = get_wallpaper(spi)
        print(f"Windows desktop wallpaper readback: {observed!r}")
    except OSError:
        print("[WARN] Wallpaper change was accepted, but path readback failed; verify visually.")
    print("PHASE 7A MANUAL APPLY COMPLETE — verify the desktop visually. No lock-screen or scheduler operation.")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"PHASE 7A FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
