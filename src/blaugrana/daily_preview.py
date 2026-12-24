"""Phase 8A: explicitly authorized, bounded, stateful daily gallery preview.

No scheduled task, desktop change, model update or new network permissions.
The first run seeds the index baseline and previews its first listed gallery.
Subsequent runs queue newly observed gallery IDs and consume at most one.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import re
import sys
import tempfile

from .dataset import directory, read_regular
from .gallery_discovery import _candidate, MAX_GALLERIES
from .gallery_input import MAX_SCAN_PHOTOS, require, sha
from .gallery_pipeline import GalleryCapacityError, gates, scan_gallery
from .ml_classifier import (RUN_ID, CLASSIFIER_ID, HEX, canonical_json, json_bytes,
                            valid_id, CANDIDATE_MARGIN, REVIEW_MARGIN)

MAX_TRACKED = 1024
MAX_STATE_BYTES = 512 * 1024
GALLERY_ID = re.compile(r"[1-9][0-9]{0,14}")
SCAN_ID = re.compile(r"scan-[0-9a-f]{20}")
STATE_NAME = "preview-state.json"
LOCK_NAME = "preview.lock"
INTENT_NAME = "apply-intent.json"


def approved(url):
    require(type(url) is str, "Invalid gallery URL type")
    g = _candidate(url)
    require(g is not None and g.url == url, "Noncanonical or unapproved gallery URL")
    return g


def index_galleries(urls):
    require(type(urls) is list and 1 <= len(urls) <= MAX_GALLERIES,
            "Empty or invalid index result")
    seen = set()
    result = []
    for url in urls:
        g = approved(url)
        require(g.gallery_id not in seen, "Repeated/conflicting index gallery ID")
        seen.add(g.gallery_id)
        result.append(g)
    return result


def validate_state(state, run_id, classifier_id):
    valid_id(run_id, RUN_ID)
    valid_id(classifier_id, CLASSIFIER_ID)
    require(type(state) is dict and set(state) == {
        "schema", "training_run", "classifier_id", "baseline", "pending", "completed", "deferred"
    } and type(state["schema"]) is int and state["schema"] == 1
        and state["training_run"] == run_id and state["classifier_id"] == classifier_id,
        "Daily state schema or frozen classifier mismatch")
    baseline, pending, completed, deferred = (state[k] for k in ("baseline", "pending", "completed", "deferred"))
    require(all(type(x) is list for x in (baseline, pending, completed, deferred))
            and 1 <= len(baseline) + len(pending) + len(completed) + len(deferred) <= MAX_TRACKED,
            "Invalid or excessive daily gallery history")
    seen = set()

    def add(gid):
        require(type(gid) is str and GALLERY_ID.fullmatch(gid) is not None and gid not in seen,
                "Invalid or repeated daily history gallery ID")
        seen.add(gid)

    for gid in baseline:
        add(gid)
    for url in pending:
        add(approved(url).gallery_id)
    for entry in completed:
        require(type(entry) is dict and set(entry) == {"url", "scan_id", "candidate_sha256"},
                "Invalid completed gallery entry")
        add(approved(entry["url"]).gallery_id)
        valid_id(entry["scan_id"], SCAN_ID)
        if entry["candidate_sha256"] is not None:
            valid_id(entry["candidate_sha256"], HEX)
    for entry in deferred:
        require(type(entry) is dict and set(entry) == {"url", "reason"}
                and entry["reason"] == "verified-inventory-capacity", "Invalid deferred gallery entry")
        add(approved(entry["url"]).gallery_id)
    return state


def state_file(parent):
    return directory(parent) / STATE_NAME


def load_state(parent, run_id, classifier_id):
    path = state_file(parent)
    if not os.path.lexists(path):
        return None
    raw = read_regular(path, MAX_STATE_BYTES)
    doc = json_bytes(raw)
    require(type(doc) is dict and set(doc) == {"state", "sha256"} and raw == canonical_json(doc),
            "Malformed daily state")
    require(sha(canonical_json(doc["state"])) == doc["sha256"], "Daily state hash mismatch")
    return validate_state(doc["state"], run_id, classifier_id)


def save_state(parent, state, run_id, classifier_id):
    validate_state(state, run_id, classifier_id)
    path = state_file(parent)
    if os.path.lexists(path):
        # Refuse to overwrite unexpected/reparse/malformed state.
        load_state(parent, run_id, classifier_id)
    doc = {"state": state, "sha256": sha(canonical_json(state))}
    blob = canonical_json(doc)
    require(len(blob) <= MAX_STATE_BYTES, "Daily state byte budget exceeded")
    fd, temporary = tempfile.mkstemp(prefix=".daily-", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(blob)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, path)
    except BaseException:
        if os.path.lexists(temporary):
            os.unlink(temporary)
        raise
    require(load_state(parent, run_id, classifier_id) == state, "Daily state readback mismatch")


@contextmanager
def exclusive_run(parent):
    """Single daily writer; unexpected/stale lock fails closed."""
    path = directory(parent) / LOCK_NAME
    try:
        with path.open("xb") as file:
            file.write(b"BlaugranaAI daily preview\n")
    except FileExistsError as exc:
        raise RuntimeError("Daily preview already locked; inspect before retrying") from exc
    try:
        yield
    finally:
        require(read_regular(path, 64) == b"BlaugranaAI daily preview\n", "Daily lock changed")
        path.unlink()


def discover_pending(state, urls, run_id, classifier_id):
    galleries = index_galleries(urls)
    if state is None:
        # No claim about publication dates. Avoid downloading an entire backlog.
        state = {"schema": 1, "training_run": run_id, "classifier_id": classifier_id,
                 "baseline": [g.gallery_id for g in galleries[1:]],
                 "pending": [galleries[0].url], "completed": [], "deferred": []}
        new_count = 1
    else:
        validate_state(state, run_id, classifier_id)
        known = set(state["baseline"])
        known.update(approved(u).gallery_id for u in state["pending"])
        known.update(approved(e["url"]).gallery_id for e in state["completed"])
        known.update(approved(e["url"]).gallery_id for e in state["deferred"])
        new_urls = [g.url for g in galleries if g.gallery_id not in known]
        state = {**state, "pending": state["pending"] + new_urls}
        new_count = len(new_urls)
    return validate_state(state, run_id, classifier_id), new_count


def completed_entry(data, url, scan_id, report, run_id, classifier_id, *, candidate_parent=None):
    """Bind the completion to the exact published scan; no score or image invented."""
    valid_id(scan_id, SCAN_ID)
    g = approved(url)
    require(type(report) is dict and report.get("schema") == 1
            and report.get("purpose") == "full-gallery-preview; no wallpaper change"
            and report.get("gallery_id") == g.gallery_id and report.get("gallery_url") == url
            and report.get("training_run") == run_id and report.get("classifier_id") == classifier_id
            and report.get("candidate_margin") == CANDIDATE_MARGIN
            and report.get("review_margin") == REVIEW_MARGIN,
            "Daily scan result provenance mismatch")
    raw = canonical_json(report)
    require("scan-" + sha(raw)[:20] == scan_id, "Daily scan artifact ID mismatch")
    path = directory(data / "gallery_runs") / (scan_id + ".json")
    require(read_regular(path, MAX_STATE_BYTES) == raw, "Daily scan artifact readback mismatch")
    rows = report.get("ranked")
    require(type(rows) is list and type(report.get("count")) is int
            and 0 <= report["count"] == len(rows) <= MAX_SCAN_PHOTOS,
            "Invalid daily scan coverage")
    chosen = report.get("selected_index")
    eligible = [r for r in rows if r["tier"] == "candidate"]
    require(chosen == (eligible[0]["index"] if eligible else None), "Unexpected daily selection")
    digest = None
    if chosen is not None:
        digest = valid_id(eligible[0]["bmp_sha256"], HEX)
        from .security.canonical_bmp import MAX_BMP_BYTES, validate_bmp
        blob = read_regular(directory(data / "gallery_candidates" if candidate_parent is None else candidate_parent) / (digest + ".bmp"), MAX_BMP_BYTES)
        info = validate_bmp(blob)
        require(sha(blob) == digest and (info.width, info.height) == (eligible[0]["width"], eligible[0]["height"]),
                "Daily candidate file mismatch")
    return {"url": url, "scan_id": scan_id, "candidate_sha256": digest}


def daily(data, run_id, classifier_id, launch, scan):
    """Dependency-injected integration; only the trusted scan implementation writes results."""
    gates()
    data = directory(data)
    parent = directory(data / "daily_preview", create=True)
    with exclusive_run(parent):
        require(not os.path.lexists(parent / INTENT_NAME),
                "Pending wallpaper application exists; use the authorized daily_apply command")
        state = load_state(parent, run_id, classifier_id)
        initial = state is None
        urls = launch(True, "index")
        state, new_count = discover_pending(state, urls, run_id, classifier_id)
        # Commit discovery before any heavy scan; incomplete scans remain pending.
        save_state(parent, state, run_id, classifier_id)
        if initial:
            print(f"[PASS] Initial index baseline: {len(state['baseline'])} pre-existing galleries; "
                  "first listed gallery queued for preview", flush=True)
        else:
            print(f"[PASS] New gallery IDs discovered: {new_count}", flush=True)
        print(f"[INFO] Pending galleries: {len(state['pending'])}", flush=True)
        if not state["pending"]:
            print("PHASE 8A DAILY PREVIEW PASS — no pending galleries; wallpaper unchanged.", flush=True)
            return state
        url = state["pending"][0]
        print(f"[INFO] Previewing gallery {approved(url).gallery_id} (at most one full scan per invocation)",
              flush=True)
        try:
            scan_id, report = scan(url)
        except GalleryCapacityError:
            # Only a verified inventory preflight cap may be deferred. Transport,
            # parsing, integrity, sandbox, decoding and inference failures propagate.
            state = {**state, "pending": state["pending"][1:],
                     "deferred": state["deferred"]+[{"url":url,"reason":"verified-inventory-capacity"}]}
            save_state(parent, state, run_id, classifier_id)
            print("[WARN] Gallery deferred: verified inventory exceeds full-scan limits; "
                  "no partial ranking or wallpaper change.", flush=True)
            print("PHASE 8A DAILY PREVIEW PASS — capacity deferral recorded; no wallpaper or scheduler changes.",
                  flush=True)
            return state
        entry = completed_entry(data, url, scan_id, report, run_id, classifier_id)
        state = {**state, "pending": state["pending"][1:], "completed": state["completed"] + [entry]}
        save_state(parent, state, run_id, classifier_id)
        print(f"[PASS] Completed gallery recorded: {scan_id}; pending remaining: {len(state['pending'])}", flush=True)
        print("PHASE 8A DAILY PREVIEW PASS — indexed and ranked; no wallpaper or scheduler changes.", flush=True)
        return state


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--preview", action="store_true")
    parser.add_argument("--authorized-use", action="store_true")
    args = parser.parse_args()
    if not args.preview or not args.authorized_use:
        parser.error("Both --preview and --authorized-use required")
    if sys.platform != "win32":
        parser.error("64-bit Windows required")
    gates()
    from .ml_classifier import load_run, find_classifier, verify_training_dataset
    from .security.collector_launcher import trial_profile
    from .security.dataset_ingest import sanitize_batch
    from .security.ml_final_experiment import run
    from .wallpaper_test import native_api
    project = directory(Path(__file__).absolute().parents[2])
    # Use the existing fixed-local-drive/non-elevation guard; never invoke SPI.
    native_api(project)
    data = directory(project / "data")
    training = load_run(data / "ml_runs", args.run)
    verify_training_dataset(data / "dataset" / "batches", training, exact=False)
    classifier_id, _ = find_classifier(data / "ml_classifiers", training)
    print(f"[PASS] Verified frozen run {args.run} and classifier {classifier_id}", flush=True)
    daily(data, args.run, classifier_id, trial_profile,
          lambda url: scan_gallery(data, url, args.run, classifier_id, trial_profile, sanitize_batch, run))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"PHASE 8A STOPPED: {ascii(str(exc))}", file=sys.stderr)
        sys.exit(1)
