"""One-time, opt-in gallery HTML snapshot for extractor debugging.
No HTML interpreted or rendered in the controller; no image requests.
"""
import argparse
import hashlib
from pathlib import Path
import re
import sys

from .dataset import directory, read_regular
from .gallery_discovery import _candidate
from .security import policy

MAX_SNAPSHOTS = 4


def validate_output(rows, blob):
    if (type(rows) is not list or len(rows) != 1
        or type(rows[0]) is not dict or set(rows[0]) != {"kind", "size", "sha256"}):
        raise ValueError("Unexpected snapshot output metadata")
    row = rows[0]
    if (row["kind"] != "gallery-html" or type(row["size"]) is not int
        or type(blob) is not bytes or not 0 < len(blob) <= policy.LIMITS.max_html_bytes
        or len(blob) != row["size"] or row["sha256"] != hashlib.sha256(blob).hexdigest()):
        raise ValueError("Snapshot size or digest mismatch")
    # Keep the byte-identical response as inert .txt, not an executable page.
    # Require the same encoding accepted by the existing discovery parser.
    text = blob.decode("utf-8-sig", errors="strict")
    if "\0" in text:
        raise ValueError("NUL in snapshot")
    return blob


def save_snapshot(parent, gallery_id, blob):
    if type(gallery_id) is not str or re.fullmatch(r"[1-9][0-9]{0,14}", gallery_id) is None:
        raise ValueError("Invalid gallery identifier")
    digest = hashlib.sha256(blob).hexdigest()
    validate_output([{"kind":"gallery-html","size":len(blob),"sha256":digest}],blob)
    parent = directory(parent, create=True)
    name = f"fcb-{gallery_id}-{digest[:20]}.html.txt"
    path = parent / name
    count = 0
    for entry in parent.iterdir():
        count += 1
        if count > MAX_SNAPSHOTS or re.fullmatch(r"fcb-[1-9][0-9]{0,14}-[a-f0-9]{20}\.html\.txt",entry.name) is None:
            raise ValueError("Unexpected or excessive diagnostic files")
        existing = read_regular(entry, policy.LIMITS.max_html_bytes)
        if not entry.name.endswith(hashlib.sha256(existing).hexdigest()[:20]+".html.txt"):
            raise ValueError("Existing diagnostic hash mismatch")
    if path.exists():
        if read_regular(path,policy.LIMITS.max_html_bytes) != blob:
            raise ValueError("Existing snapshot conflict")
        return path
    if count >= MAX_SNAPSHOTS:
        raise ValueError("Snapshot store limit exceeded")
    with path.open("xb") as file:
        file.write(blob)
    if read_regular(path,policy.LIMITS.max_html_bytes)!=blob:
        raise ValueError("Snapshot write verification failed")
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gallery", required=True, help="Exact approved public first-team photo gallery URL")
    parser.add_argument("--inspect", action="store_true", help="Permit one sandboxed HTML request")
    parser.add_argument("--authorized-use", action="store_true",
                        help="Confirm authorization to retrieve and share this public gallery response for debugging")
    args = parser.parse_args()
    if not args.inspect or not args.authorized_use:
        parser.error("Both --inspect and --authorized-use required")
    if policy.LIVE_NETWORK_ENABLED or policy.WALLPAPER_ENABLED:
        parser.error("Production gates must stay disabled")
    gallery = _candidate(args.gallery)
    if gallery is None or args.gallery != gallery.url:
        parser.error("Use an exact canonical first-team gallery URL (not the index)")
    if sys.platform != "win32":
        parser.error("64-bit Windows required")
    from .security.collector_launcher import trial_profile
    project = Path(__file__).absolute().parents[2]
    # The launcher fully verifies the child and cleans up before returning.
    blob = trial_profile(True, "inspect", gallery.url)
    path = save_snapshot(project / "data" / "diagnostics",gallery.gallery_id,blob)
    print(f"[PASS] One bounded HTML snapshot saved: {path}")
    print("Upload the .html.txt file for debugging; do not rename or open it as a web page.")
    print("No images fetched, labels, classifier, desktop or schedule changed.")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"SNAPSHOT STOPPED: {ascii(str(exc))}",file=sys.stderr)
        sys.exit(1)
