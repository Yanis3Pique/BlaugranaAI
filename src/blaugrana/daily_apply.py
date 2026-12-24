"""Phase 8B: explicitly authorized desktop application of a new daily gallery winner.

No lock-screen API, admin rights, shell commands, retraining or arbitrary URLs.
Shares the Phase 8A queue; old previews are never replayed as wallpaper changes.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
import tempfile

from . import daily_preview as d
from .dataset import directory, read_regular
from .gallery_input import ASSET, MAX_SCAN_PHOTOS, require, sha
from .gallery_pipeline import GalleryCapacityError, gates, scan_gallery
from .ml_classifier import (RUN_ID, CLASSIFIER_ID, HEX, canonical_json, json_bytes,
                            valid_id, fixed_number, CANDIDATE_MARGIN, REVIEW_MARGIN)
from .photo_discovery import MAX_PHOTOS
from .security.canonical_bmp import MAX_BMP_BYTES, validate_bmp
from .wallpaper_test import (native_api, get_wallpaper, apply_wallpaper,
                             MAX_SAVED, MAX_SAVED_BYTES)

AUTO_STORE = "daily_wallpapers"
MAX_INTENT_BYTES = 4096


def validate_report(report, url, run_id, classifier_id):
    """Strict validation of a published full-gallery report, including ranking."""
    gid = d.approved(url).gallery_id
    valid_id(run_id, RUN_ID)
    valid_id(classifier_id, CLASSIFIER_ID)
    require(type(report) is dict and set(report) == {
        "schema", "purpose", "gallery_id", "gallery_url", "inventory_sha256",
        "slides", "portraits", "count", "training_run", "classifier_id",
        "candidate_margin", "review_margin", "ranked", "selected_index"
    }, "Invalid full-gallery report fields")
    require(type(report["schema"]) is int and report["schema"] == 1
            and report["purpose"] == "full-gallery-preview; no wallpaper change"
            and report["gallery_id"] == gid and report["gallery_url"] == url
            and report["training_run"] == run_id and report["classifier_id"] == classifier_id
            and report["candidate_margin"] == CANDIDATE_MARGIN
            and report["review_margin"] == REVIEW_MARGIN,
            "Full-gallery report provenance mismatch")
    valid_id(report["inventory_sha256"], HEX)
    slides, portraits, count = (report[k] for k in ("slides","portraits","count"))
    rows = report["ranked"]
    require(all(type(x) is int for x in (slides,portraits,count))
            and 1 <= slides <= MAX_PHOTOS and 0 <= portraits <= slides
            and 0 <= count == slides-portraits <= MAX_SCAN_PHOTOS
            and type(rows) is list and len(rows) == count,
            "Incomplete full-gallery coverage")
    indices, assets = set(), set()
    for row in rows:
        require(type(row) is dict and set(row) == {
            "index","group","photo","asset","source_sha256","bmp_sha256",
            "width","height","margin","tier"
        }, "Invalid full-gallery score row")
        index, photo, w, h = (row[k] for k in ("index","photo","width","height"))
        require(all(type(x) is int for x in (index,photo,w,h))
                and 0 <= index < count and index not in indices and photo == index+1
                and row["group"] == "fcb-"+gid
                and 1600 <= w <= 2400 and 900 <= h <= 1500 and w >= 1.3*h,
                "Invalid full-gallery score dimensions or index")
        indices.add(index)
        asset = valid_id(row["asset"], ASSET)
        require(asset not in assets,"Duplicate full-gallery asset")
        assets.add(asset)
        valid_id(row["source_sha256"], HEX)
        valid_id(row["bmp_sha256"], HEX)
        m = fixed_number(row["margin"], 1e6)
        tier = "candidate" if m >= CANDIDATE_MARGIN else "borderline" if m >= REVIEW_MARGIN else "reject"
        require(row["tier"] == tier, "Inconsistent full-gallery tier")
    require(rows == sorted(rows, key=lambda x:(-x["margin"],x["photo"])), "Unsorted full-gallery report")
    winner = next((r for r in rows if r["tier"] == "candidate"), None)
    chosen = report["selected_index"]
    require((chosen is None if winner is None else type(chosen) is int and chosen == winner["index"]),
            "Unexpected full-gallery winner")
    return winner


def load_report(data, scan_id, url, run_id, classifier_id):
    valid_id(scan_id, d.SCAN_ID)
    raw = read_regular(directory(data/"gallery_runs")/(scan_id+".json"), d.MAX_STATE_BYTES)
    report = json_bytes(raw)
    require(raw == canonical_json(report) and "scan-"+sha(raw)[:20] == scan_id,
            "Published scan hash mismatch")
    validate_report(report,url,run_id,classifier_id)
    return report


def checked_store(data):
    """Only app-managed, exact canonical BMP filenames in the isolated auto store."""
    parent = directory(data/AUTO_STORE,create=True)
    records = {}
    total = 0
    for i, path in enumerate(parent.iterdir(),1):
        require(i <= MAX_SAVED and path.suffix == ".bmp", "Unexpected auto wallpaper store entry")
        digest = valid_id(path.stem, HEX)
        blob = read_regular(path,MAX_BMP_BYTES)
        info = validate_bmp(blob)
        require(sha(blob)==digest and 1600<=info.width<=2400 and 900<=info.height<=1500
                and info.width>=1.3*info.height,"Invalid saved auto wallpaper")
        total += len(blob)
        require(total<=MAX_SAVED_BYTES,"Auto wallpaper store byte limit")
        records[digest] = path
    return records


def path_matches(path, observed):
    # Do not normalize/resolve untrusted symlinks or follow paths from readback.
    return type(observed) is str and os.path.normcase(str(path)) == os.path.normcase(observed)


def apply_verified(data, row, read_desktop, set_desktop):
    """Only an independently revalidated canonical winning BMP reaches Windows."""
    require(row is not None and row["tier"]=="candidate" and row["margin"]>=CANDIDATE_MARGIN,
            "No eligible winning candidate")
    digest = valid_id(row["bmp_sha256"],HEX)
    records = checked_store(data)
    require(digest in records,"Winning auto wallpaper missing")
    path = records[digest]
    require(len(str(path))<260,"Auto wallpaper path too long")
    blob = read_regular(path,MAX_BMP_BYTES)
    info = validate_bmp(blob)
    require(sha(blob)==digest and (info.width,info.height)==(row["width"],row["height"]),
            "Winning auto wallpaper changed")
    previous = read_desktop()
    if not path_matches(path,previous):
        # Recheck the exact bytes immediately before the single desktop action.
        require(read_regular(path,MAX_BMP_BYTES)==blob,"Wallpaper changed before application")
        set_desktop(path)
    else:
        print("[PASS] Winning wallpaper already active; no repeat desktop action",flush=True)
    require(path_matches(path,read_desktop()),
            "Desktop wallpaper readback differs; intent retained, inspect Windows")
    print(f"[PASS] Desktop wallpaper verified: {path}",flush=True)
    return previous, path


def prune_store(data, previous, current, read_desktop):
    """Retain the active and immediately preceding auto wallpaper, if present."""
    require(path_matches(current,read_desktop()),"Desktop changed; auto retention stopped")
    records = checked_store(data)
    for path in records.values():
        if path != current and not path_matches(path,previous):
            # All entries were independently checked; never delete from other stores.
            require(path_matches(current,read_desktop()),"Desktop changed during retention")
            path.unlink()
    print("[PASS] Automatic wallpaper retention checked",flush=True)


def validate_intent(payload, run_id, classifier_id):
    require(type(payload) is dict and set(payload)=={"schema","run","classifier","entry"}
            and type(payload["schema"]) is int and payload["schema"]==1
            and payload["run"]==run_id and payload["classifier"]==classifier_id,
            "Invalid pending application provenance")
    e = payload["entry"]
    require(type(e) is dict and set(e)=={"url","scan_id","candidate_sha256"},
            "Invalid pending application entry")
    d.approved(e["url"]); valid_id(e["scan_id"],d.SCAN_ID); valid_id(e["candidate_sha256"],HEX)
    return e


def load_intent(parent, run_id, classifier_id):
    path = directory(parent)/d.INTENT_NAME
    if not os.path.lexists(path):
        return None
    raw = read_regular(path,MAX_INTENT_BYTES)
    doc = json_bytes(raw)
    require(type(doc) is dict and set(doc)=={"payload","sha256"} and raw==canonical_json(doc)
            and sha(canonical_json(doc["payload"]))==doc["sha256"],
            "Pending application hash or format mismatch")
    return validate_intent(doc["payload"],run_id,classifier_id)


def save_intent(parent, entry, run_id, classifier_id):
    payload = {"schema":1,"run":run_id,"classifier":classifier_id,"entry":entry}
    validate_intent(payload,run_id,classifier_id)
    blob = canonical_json({"payload":payload,"sha256":sha(canonical_json(payload))})
    require(len(blob)<=MAX_INTENT_BYTES,"Pending application byte limit")
    parent = directory(parent)
    path = parent/d.INTENT_NAME
    require(not os.path.lexists(path),"Pending application already exists")
    fd,tmp = tempfile.mkstemp(prefix=".intent-",suffix=".tmp",dir=parent)
    try:
        with os.fdopen(fd,"wb") as file:
            file.write(blob); file.flush(); os.fsync(file.fileno())
        require(not os.path.lexists(path),"Pending application appeared concurrently")
        os.rename(tmp,path)
    except BaseException:
        if os.path.lexists(tmp): os.unlink(tmp)
        raise
    require(load_intent(parent,run_id,classifier_id)==entry,"Pending application readback mismatch")


def finish(parent,state,entry,run_id,classifier_id):
    require(state["pending"] and state["pending"][0]==entry["url"],"Pending queue changed")
    state = {**state,"pending":state["pending"][1:],"completed":state["completed"]+[entry]}
    d.save_state(parent,state,run_id,classifier_id)
    print(f"[PASS] Completed gallery recorded: {entry['scan_id']}; pending remaining: {len(state['pending'])}",flush=True)
    return state


def recover(data,parent,state,entry,run_id,classifier_id,read_desktop,set_desktop):
    require(state is not None,"Application intent has no matching queue state")
    if entry in state["completed"]:
        # State commit succeeded before a crash; do not apply a second time.
        (parent/d.INTENT_NAME).unlink()
        print("[PASS] Recovered already-completed application intent",flush=True)
        return state
    require(state["pending"] and state["pending"][0]==entry["url"],"Intent does not match pending queue")
    report = load_report(data,entry["scan_id"],entry["url"],run_id,classifier_id)
    winner = validate_report(report,entry["url"],run_id,classifier_id)
    require(winner is not None and winner["bmp_sha256"]==entry["candidate_sha256"],
            "Intent does not match verified winner")
    observed = d.completed_entry(data,entry["url"],entry["scan_id"],report,run_id,classifier_id,
                                 candidate_parent=data/AUTO_STORE)
    require(observed==entry,"Pending application candidate mismatch")
    previous,current = apply_verified(data,winner,read_desktop,set_desktop)
    state = finish(parent,state,entry,run_id,classifier_id)
    (parent/d.INTENT_NAME).unlink()
    prune_store(data,previous,current,read_desktop)
    return state


def daily(data,run_id,classifier_id,launch,scan,read_desktop,set_desktop):
    gates()
    data = directory(data)
    parent = directory(data/"daily_preview",create=True)
    with d.exclusive_run(parent):
        state = d.load_state(parent,run_id,classifier_id)
        intent = load_intent(parent,run_id,classifier_id)
        if intent is not None:
            print("[INFO] Recovering pending application without image downloads",flush=True)
            state = recover(data,parent,state,intent,run_id,classifier_id,read_desktop,set_desktop)
            print("PHASE 8B DAILY APPLY PASS — pending application recovered.",flush=True)
            return state
        state,new_count = d.discover_pending(state,launch(True,"index"),run_id,classifier_id)
        d.save_state(parent,state,run_id,classifier_id)
        print(f"[PASS] Newly queued galleries: {new_count}; pending: {len(state['pending'])}",flush=True)
        if not state["pending"]:
            print("PHASE 8B DAILY APPLY PASS — no pending galleries; wallpaper unchanged.",flush=True)
            return state
        url = state["pending"][0]
        checked_store(data)
        try:
            scan_id,report = scan(url)
        except GalleryCapacityError:
            state = {**state,"pending":state["pending"][1:],
                     "deferred":state["deferred"]+[{"url":url,"reason":"verified-inventory-capacity"}]}
            d.save_state(parent,state,run_id,classifier_id)
            print("PHASE 8B DAILY APPLY PASS — inventory cap; deferred, wallpaper unchanged.",flush=True)
            return state
        winner = validate_report(report,url,run_id,classifier_id)
        entry = d.completed_entry(data,url,scan_id,report,run_id,classifier_id,
                                  candidate_parent=data/AUTO_STORE)
        if winner is None:
            state = finish(parent,state,entry,run_id,classifier_id)
            print("PHASE 8B DAILY APPLY PASS — no qualifying candidate; wallpaper unchanged.",flush=True)
            return state
        save_intent(parent,entry,run_id,classifier_id)
        state = recover(data,parent,state,entry,run_id,classifier_id,read_desktop,set_desktop)
        print("PHASE 8B DAILY APPLY PASS — verified winning desktop wallpaper applied.",flush=True)
        return state


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run",required=True)
    parser.add_argument("--apply",action="store_true")
    parser.add_argument("--authorized-use",action="store_true")
    args = parser.parse_args(argv)
    if not args.apply or not args.authorized_use:
        parser.error("Both --apply and --authorized-use required")
    if sys.platform!="win32":
        parser.error("64-bit Windows required")
    gates()
    project = directory(Path(__file__).absolute().parents[2])
    spi = native_api(project)
    from .ml_classifier import load_run,find_classifier,verify_training_dataset
    from .security.collector_launcher import trial_profile
    from .security.dataset_ingest import sanitize_batch
    from .security.ml_final_experiment import run
    data = directory(project/"data")
    training = load_run(data/"ml_runs",args.run)
    verify_training_dataset(data/"dataset"/"batches",training,exact=False)
    cid,_ = find_classifier(data/"ml_classifiers",training)
    print(f"[PASS] Verified frozen run {args.run} and classifier {cid}",flush=True)
    daily(data,args.run,cid,trial_profile,
          lambda url:scan_gallery(data,url,args.run,cid,trial_profile,sanitize_batch,run,
                                  candidate_parent=data/AUTO_STORE),
          lambda:get_wallpaper(spi),lambda path:apply_wallpaper(spi,path))


def cli(argv=None):
    try:
        main(argv)
        return 0
    except Exception as exc:
        print(f"PHASE 8B STOPPED: {ascii(str(exc))}",file=sys.stderr,flush=True)
        return 1


if __name__=="__main__":
    sys.exit(cli())
