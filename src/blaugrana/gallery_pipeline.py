"""Phase 7D: bounded, explicitly authorized full-gallery scan; no wallpaper change.
Parent keeps reconstructed BMPs only; remote bytes are decoded in the existing worker.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import sys
import time

from .dataset import Batch, InputPhoto, directory
from .gallery_discovery import _candidate
from .gallery_slides import (PAGE_SIZE, inventory_page,
                             validate_inventory_document)
from .ml_classifier import (CANDIDATE_MARGIN, REVIEW_MARGIN, MAX_REVIEW_BYTES,
                           MAX_REVIEW_IMAGES, write_new_json, fixed_number)
from .security import policy
from .wallpaper_test import save_canonical

from .gallery_input import (GalleryImage, validate_image, require, sha,
                            MAX_SCAN_PHOTOS)
from .gallery_checkpoint import (load_checkpoint, save_checkpoint, discard_checkpoint)

MAX_SCAN_SOURCE_BYTES = 128 * 1024**2
MAX_SCAN_SECONDS = 1800


class GalleryCapacityError(ValueError):
    """Verified inventory exceeds the bounded full-scan preflight budget."""


def gates():
    require(not policy.LIVE_NETWORK_ENABLED and not policy.WALLPAPER_ENABLED,
            "Production deployment gates must stay disabled")


def deadline_check(start):
    require(time.monotonic()-start <= MAX_SCAN_SECONDS,"Full scan elapsed-time budget exceeded")


def collect_gallery(url, launch, sanitize, start, *, cache_parent=None):
    """Enumerate and download each eligible inventory position exactly once."""
    gallery=_candidate(url)
    require(gallery is not None and url==gallery.url,"Exact canonical gallery URL required")
    deadline_check(start)
    document=launch(True,"gallery-inventory",gallery.url)
    inv=validate_inventory_document(document,gallery.gallery_id)
    print(f"[PASS] Gallery {inv.gallery_id}: {inv.slides} slides, {inv.portraits} portrait-marked excluded, "
          f"{len(inv.photos)} eligible desktop photos",flush=True)
    if len(inv.photos)>MAX_SCAN_PHOTOS:
        raise GalleryCapacityError(f"Gallery exceeds full-scan limit {MAX_SCAN_PHOTOS}; no partial selection")
    if sum(54+((p.width*3+3)&~3)*p.height for p in inv.photos)>MAX_REVIEW_BYTES:
        raise GalleryCapacityError("Gallery exceeds canonical input budget; no partial selection")
    if cache_parent is not None and inv.photos:
        cached=load_checkpoint(cache_parent,inv)
        if cached is not None:
            print(f"[PASS] Reused {len(cached)} verified canonical BMPs from matching gallery checkpoint",flush=True)
            return inv,cached
    result=[]
    source_total=0
    bmp_total=0
    group="fcb-"+inv.gallery_id
    for offset in range(0,len(inv.photos),PAGE_SIZE):
        deadline_check(start)
        expected=inventory_page(inv,offset)
        print(f"[INFO] Full scan photos {offset+1}–{offset+len(expected)} / {len(inv.photos)}",flush=True)
        page=launch(True,"gallery-page",gallery.url,offset=offset,inventory=document)
        require(type(page) is list and len(page)==len(expected),"Incomplete gallery page")
        inputs=[]
        for (name,blob),candidate in zip(page,expected):
            require(type(name) is str and name.rsplit(".",1)[0]==candidate.asset_id
                    and name.rsplit(".",1)[-1] in ("jpg","png","webp")
                    and type(blob) is bytes and 0<len(blob)<=8*1024**2,
                    "Unexpected gallery page asset")
            source_total+=len(blob)
            require(source_total<=MAX_SCAN_SOURCE_BYTES,"Scan source-byte budget exceeded")
            inputs.append(InputPhoto(name,sha(blob),blob))
        # No labels are published; this uses the existing in-memory batch API.
        batch=Batch("positive",group,group)
        sanitize(inputs,batch)
        require(len(batch.records)==len(expected),"Incomplete sanitizer result")
        for index,(record,source,candidate) in enumerate(zip(batch.records,inputs,expected),offset+1):
            require(record["source_filename"]==source.name
                    and record["source_sha256"]==source.digest
                    and (record["width"],record["height"])==(candidate.width,candidate.height),
                    "Sanitizer source or decoded dimension mismatch")
            bmp=batch.images[record["bmp_sha256"]]
            item=validate_image(GalleryImage(group,index,candidate.asset_id,source.digest,
                            record["bmp_sha256"],record["width"],record["height"],bmp))
            bmp_total+=len(bmp)
            require(bmp_total<=MAX_REVIEW_BYTES,"Scan BMP-byte budget exceeded")
            result.append(item)
        deadline_check(start)
    require(len(result)==len(inv.photos),"Incomplete gallery coverage")
    print(f"[PASS] All {len(result)} eligible photos reconstructed; {bmp_total/1024**2:.1f} MiB canonical BMPs",
          flush=True)
    if cache_parent is not None and result:
        save_checkpoint(cache_parent,inv,result)
        print("[PASS] Complete verified gallery checkpoint saved before ML inference",flush=True)
    return inv,result


def stage_gallery_inputs(items,dest):
    """Called by the existing isolated ML controller before the worker starts."""
    require(type(items) in (list,tuple) and 1<=len(items)<=min(MAX_SCAN_PHOTOS,MAX_REVIEW_IMAGES),
            "Invalid full-gallery inference count")
    dest.mkdir()
    rows=[]
    total=0
    assets=set()
    group=items[0].group
    for index,item in enumerate(items):
        validate_image(item)
        require(item.group==group and item.photo==index+1 and item.asset not in assets,
                "Invalid gallery inference sequence")
        assets.add(item.asset)
        total+=len(item.bmp)
        require(total<=MAX_REVIEW_BYTES,"Gallery inference BMP budget exceeded")
        with (dest/f"{index:04d}.bmp").open("xb") as file:
            file.write(item.bmp)
        rows.append({"index":index,"group":group,"photo":item.photo,"bmp_sha256":item.bmp_sha256,
                     "width":item.width,"height":item.height})
    print(f"[PASS] {len(rows)} full-gallery BMPs staged for offline inference",flush=True)
    return rows


def assemble_report(inv,items,score_report,run_id,classifier_id,url):
    """Verify one score per original inventory position, then rank the complete scan."""
    expected_meta={"training_run":run_id,"classifier_id":classifier_id,
                   "candidate_margin":CANDIDATE_MARGIN,"review_margin":REVIEW_MARGIN}
    require(type(score_report) is dict and all(score_report.get(k)==v for k,v in expected_meta.items()),
            "Unexpected score provenance")
    rows=score_report.get("ranked")
    require(type(rows) is list and score_report.get("count")==len(items)==len(rows)==len(inv.photos),
            "Incomplete gallery inference result")
    gallery=_candidate(url)
    require(gallery is not None and gallery.url==url and gallery.gallery_id==inv.gallery_id,
            "Gallery URL/inventory mismatch")
    for pos,(item,photo) in enumerate(zip(items,inv.photos),1):
        require(item.group=="fcb-"+inv.gallery_id and item.photo==pos and item.asset==photo.asset_id
                and (item.width,item.height)==(photo.width,photo.height),"Gallery input/inventory mismatch")
    indexed={}
    for row in rows:
        require(type(row) is dict and set(row)=={"index","group","photo","bmp_sha256","width","height","margin","tier"},
                "Invalid gallery score row")
        index=row["index"]
        require(type(index) is int and 0<=index<len(items) and index not in indexed,
                "Duplicate or invalid gallery score index")
        item=items[index]
        require((row["group"],row["photo"],row["bmp_sha256"],row["width"],row["height"])
                ==(item.group,item.photo,item.bmp_sha256,item.width,item.height),"Gallery score/image mismatch")
        validate_image(item)
        margin=fixed_number(row["margin"],1e6)
        tier="candidate" if margin>=CANDIDATE_MARGIN else "borderline" if margin>=REVIEW_MARGIN else "reject"
        require(row["tier"]==tier,"Gallery score tier mismatch")
        indexed[index]={**row,"asset":item.asset,"source_sha256":item.source_sha256}
    ranked=sorted(indexed.values(),key=lambda x:(-x["margin"],x["photo"]))
    best=next((x for x in ranked if x["tier"]=="candidate"),None)
    return {"schema":1,"purpose":"full-gallery-preview; no wallpaper change",
            "gallery_id":inv.gallery_id,"gallery_url":url,"inventory_sha256":inv.digest,
            "slides":inv.slides,"portraits":inv.portraits,"count":len(items),
            "training_run":run_id,"classifier_id":classifier_id,
            "candidate_margin":CANDIDATE_MARGIN,"review_margin":REVIEW_MARGIN,
            "ranked":ranked,"selected_index":None if best is None else best["index"]}


def scan_gallery(data,url,run_id,classifier_id,launch,sanitize,score,*,candidate_parent=None):
    """Reusable opt-in scan; caller verifies frozen training provenance first."""
    gates()
    data=directory(data)
    start=time.monotonic()
    cache_parent=data/"gallery_checkpoints"
    inv,items=collect_gallery(url,launch,sanitize,start,cache_parent=cache_parent)
    if items:
        deadline_check(start)
        scored=score("gallery-preview",run_id,gallery_images=items)
    else:
        print("No eligible landscape photos; wallpaper unchanged.")
        scored={"training_run":run_id,"classifier_id":classifier_id,
                "candidate_margin":CANDIDATE_MARGIN,"review_margin":REVIEW_MARGIN,
                "count":0,"ranked":[]}
    deadline_check(start)
    report=assemble_report(inv,items,scored,run_id,classifier_id,url)
    for row in report["ranked"]:
        print(f"Gallery photo {row['photo']:02d} | {row['width']}x{row['height']} | "
              f"margin {row['margin']:+.4f} | {row['tier']}")
    chosen=report["selected_index"]
    if chosen is None:
        print("No candidate passed the fixed margin; wallpaper unchanged.")
    else:
        selected=items[chosen]
        path=save_canonical(data/"gallery_candidates" if candidate_parent is None else candidate_parent,
                            selected.bmp,selected.bmp_sha256)
        print(f"[PASS] Best candidate saved as canonical BMP: {path}")
    artifact,path=write_new_json(data/"gallery_runs","scan",report)
    print(f"Full-gallery report: {path}")
    print(f"Candidates: {sum(r['tier']=='candidate' for r in report['ranked'])}; "
          f"borderline: {sum(r['tier']=='borderline' for r in report['ranked'])}; "
          f"reject: {sum(r['tier']=='reject' for r in report['ranked'])}")
    if items:
        discard_checkpoint(cache_parent,inv)
        print("[PASS] Completed gallery checkpoint removed",flush=True)
    print("PHASE 7D FULL SCAN PASS — complete bounded gallery review; no labels or wallpaper changed.")

    return artifact,report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run",required=True)
    parser.add_argument("--gallery",required=True)
    parser.add_argument("--scan",action="store_true")
    parser.add_argument("--authorized-use",action="store_true")
    args=parser.parse_args()
    if not args.scan or not args.authorized_use:
        parser.error("Both --scan and --authorized-use required")
    gates()
    if sys.platform!="win32":
        parser.error("64-bit Windows required")
    from .ml_classifier import load_run,find_classifier,verify_training_dataset
    from .security.collector_launcher import trial_profile
    from .security.dataset_ingest import sanitize_batch
    from .security.ml_final_experiment import run
    project=directory(Path(__file__).absolute().parents[2])
    data=directory(project/"data")
    training=load_run(data/"ml_runs",args.run)
    verify_training_dataset(data/"dataset"/"batches",training,exact=False)
    classifier_id,_=find_classifier(data/"ml_classifiers",training)
    scan_gallery(data,args.gallery,args.run,classifier_id,trial_profile,sanitize_batch,run)


if __name__=="__main__":
    try:
        main()
    except Exception as exc:
        print(f"PHASE 7D STOPPED: {ascii(str(exc))}",file=sys.stderr)
        sys.exit(1)
