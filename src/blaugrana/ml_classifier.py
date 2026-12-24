"""Frozen experimental linear SVM and unseen-gallery preview; stdlib only."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import re
import struct
import tempfile

from .dataset import directory, identifier, read_regular
from .dataset_review import audit, load_manifest, verified_image, unique_object
from .near_duplicate_audit import perceptual_hash
from .ml_dataset import (MAX_IMAGES, PREPROCESS, METHODS, SCHEMA, canonical_json,
    labels_groups, validate_feature_matrix, validate_scores, summarize)
from .security.ml_pinned_stage import MODEL_SHA, MANIFEST_SHA, DIM
from .security.canonical_bmp import MAX_DIMENSION, MAX_OUTPUT_PIXELS

RUN_ID = re.compile(r"run-[0-9a-f]{20}")
CLASSIFIER_ID = re.compile(r"classifier-[0-9a-f]{20}")
HEX = re.compile(r"[0-9a-f]{64}")
GALLERY = re.compile(r"fcb-[0-9]{1,15}")
LOCAL_TEST = re.compile(r"local-test-[a-z0-9][a-z0-9_-]{0,36}")
REVIEW_MARGIN = 0.25
CANDIDATE_MARGIN = 0.50
MAX_REVIEW_IMAGES = 80
MAX_REVIEW_BYTES = 512 * 1024**2
MAX_PARAMETER = 1e4
MAX_RUN_MANIFEST = 512 * 1024
MAX_ARTIFACTS = 512


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def json_bytes(blob):
    def bad_constant(value):
        raise ValueError("Nonfinite JSON constant")
    return json.loads(blob.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=bad_constant)


def check(condition, message):
    if not condition:
        raise ValueError(message)


def valid_id(value, pattern):
    check(type(value) is str and pattern.fullmatch(value), "Invalid artifact identifier")
    return value


def fixed_number(value, bound=MAX_PARAMETER):
    check(type(value) in (float,int) and math.isfinite(value) and abs(value)<=bound, "Invalid numeric classifier parameter")
    return float(value)


@dataclass(frozen=True)
class Run:
    id: str
    rows: list
    features: bytes
    manifest_sha256: str
    report: dict


def _validate_rows(rows):
    check(type(rows) is list and 2 <= len(rows) <= MAX_IMAGES, "Invalid training rows")
    seen=set()
    for i,row in enumerate(rows):
        check(type(row) is dict and set(row)=={"index","bmp_sha256","batch","group","label","width","height"}, "Unexpected training row fields")
        check(type(row["index"]) is int and row["index"]==i, "Unexpected training row index")
        check(type(row["bmp_sha256"]) is str and HEX.fullmatch(row["bmp_sha256"]) and row["bmp_sha256"] not in seen, "Invalid or duplicate BMP digest")
        seen.add(row["bmp_sha256"])
        identifier(row["batch"]); identifier(row["group"])
        w,h=row["width"],row["height"]
        check(type(w) is int and type(h) is int and 1<=w<=MAX_DIMENSION and 1<=h<=MAX_DIMENSION and w*h<=MAX_OUTPUT_PIXELS, "Invalid training image dimensions")
    labels_groups(rows)


def load_run(parent, run_id):
    run_id=valid_id(run_id,RUN_ID)
    folder=directory(Path(parent)/run_id)
    raw=read_regular(folder/"manifest.json",MAX_RUN_MANIFEST)
    meta=json_bytes(raw)
    base={"schema":SCHEMA,"preprocess":PREPROCESS,"model_sha256":MODEL_SHA,
          "wheel_manifest_sha256":MANIFEST_SHA,"dimension":DIM,"feature_dtype":"<f4",
          "score_dtype":"<f8","score_order":[x[0] for x in METHODS]}
    expected=set(base)|{"rows","features_sha256","scores_sha256","report_sha256"}
    check(type(meta) is dict and set(meta)==expected and all(meta[k]==v for k,v in base.items()), "Incompatible Phase 6C manifest")
    rows=meta["rows"]; _validate_rows(rows)
    base["rows"]=rows
    check("run-"+sha(canonical_json(base))[:20]==run_id, "Run identifier/hash mismatch")
    check(raw==canonical_json(meta), "Noncanonical run manifest")
    for field in ("features_sha256","scores_sha256","report_sha256"):
        check(type(meta[field]) is str and HEX.fullmatch(meta[field]), "Invalid artifact digest")
    count=len(rows)
    features=read_regular(folder/"features.f32",count*DIM*4)
    scores=read_regular(folder/"scores.f64",len(METHODS)*count*8)
    report=read_regular(folder/"evaluation.json",MAX_RUN_MANIFEST)
    check(sha(features)==meta["features_sha256"] and sha(scores)==meta["scores_sha256"] and sha(report)==meta["report_sha256"], "Phase 6C artifact hash mismatch")
    validate_feature_matrix(features,count); validate_scores(scores,count)
    reconstructed=summarize(rows,scores)
    check(report==canonical_json(reconstructed), "OOF evaluation report mismatch")
    return Run(run_id,rows,features,sha(raw),reconstructed)


def verify_training_dataset(parent, run, *, exact):
    parent=directory(parent)
    report=audit(parent)
    wanted={r["bmp_sha256"] for r in run.rows}
    if exact:
        check(wanted==set(report["images"]), "Dataset changed: re-run Phase 6C before fitting")
    else:
        check(wanted.issubset(report["images"]), "Training images missing")
    manifests={}
    for row in run.rows:
        batch=row["batch"]
        if batch not in manifests:
            manifest=load_manifest(parent/batch,("positive","negative"))
            manifests[batch]={r["bmp_sha256"]:r for r in manifest["records"]}
        actual=manifests[batch].get(row["bmp_sha256"])
        check(actual is not None and report["images"].get(row["bmp_sha256"])==(batch,row["label"],row["group"]) and (actual["width"],actual["height"])==(row["width"],row["height"]), "Training dataset identity changed")
    return report


def feature_rows(blob,count):
    check(type(count) is int and 1<=count<=MAX_IMAGES and len(blob)==count*DIM*4, "Invalid feature matrix size")
    for row in struct.iter_unpack(f"<{DIM}f",blob):
        check(all(math.isfinite(x) for x in row) and abs(math.sqrt(math.fsum(x*x for x in row))-1)<=1e-4, "Invalid feature vector")
        yield row


def decision(coef,intercept,row):
    check(len(coef)==DIM and len(row)==DIM, "Wrong decision dimensions")
    score=math.fsum(w*x for w,x in zip(coef,row))+intercept
    check(math.isfinite(score) and abs(score)<=1e6, "Invalid decision margin")
    return score


def verify_parameters(blob,features,count):
    check(len(blob)==(DIM+1+count)*8, "Unexpected numeric fit output size")
    values=struct.unpack(f"<{DIM+1+count}d",blob)
    coef=[fixed_number(v) for v in values[:DIM]]
    intercept=fixed_number(values[DIM])
    check(any(w!=0 for w in coef), "Degenerate classifier")
    scores=[]
    for row,observed in zip(feature_rows(features,count),values[DIM+1:]):
        expected=decision(coef,intercept,row)
        check(math.isfinite(observed) and math.isclose(expected,observed,rel_tol=1e-9,abs_tol=1e-8), "Exported coefficients do not reproduce worker scores")
        scores.append(expected)
    return coef,intercept,scores


def classifier_document(run,coef,intercept):
    labels,groups=labels_groups(run.rows)
    return {"schema":1,"purpose":"review-only-experimental","algorithm":"linear-svm",
            "parameters":{"C":1.0,"class_weight":"balanced","dual":"auto","max_iter":10000,"random_state":0},
            "training_run":run.id,"training_manifest_sha256":run.manifest_sha256,
            "model_sha256":MODEL_SHA,"wheel_manifest_sha256":MANIFEST_SHA,
            "preprocess":PREPROCESS,"dimension":DIM,
            "training_images":len(labels),"training_positive":sum(labels),"training_groups":len(set(groups)),
            "review_margin":REVIEW_MARGIN,"candidate_margin":CANDIDATE_MARGIN,
            "coef":list(coef),"intercept":intercept}


def validate_classifier(document,run):
    check(type(document) is dict and "coef" in document and "intercept" in document, "Invalid classifier document")
    coeff=document["coef"]
    check(type(coeff) is list and len(coeff)==DIM, "Invalid coefficient count")
    coeff=[fixed_number(v) for v in coeff]
    intercept=fixed_number(document["intercept"])
    check(any(w!=0 for w in coeff), "Degenerate classifier")
    expected=classifier_document(run,coeff,intercept)
    check(document==expected, "Classifier metadata or provenance mismatch")
    return expected


def write_new_json(parent,prefix,document):
    parent=directory(parent,create=True)
    data=canonical_json(document)
    artifact_id=prefix+"-"+sha(data)[:20]
    path=parent/(artifact_id+".json")
    if path.exists():
        check(read_regular(path,len(data))==data,"Existing artifact conflict")
        return artifact_id,path
    fd,tmp=tempfile.mkstemp(prefix=".ml-",suffix=".tmp",dir=parent)
    try:
        with os.fdopen(fd,"wb") as file:
            file.write(data)
        check(not path.exists(),"Artifact appeared concurrently")
        os.rename(tmp,path)  # Windows refuses existing destination.
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return artifact_id,path


def export_classifier(parent,run,coef,intercept):
    doc=validate_classifier(classifier_document(run,coef,intercept),run)
    return write_new_json(parent,"classifier",doc)


def find_classifier(parent,run):
    parent=directory(parent)
    matches=[]
    for i,path in enumerate(sorted(parent.iterdir(),key=lambda p:p.name),1):
        check(i<=MAX_ARTIFACTS,"Too many classifier artifacts")
        check(path.suffix==".json" and CLASSIFIER_ID.fullmatch(path.stem),"Unexpected classifier artifact")
        raw=read_regular(path,MAX_RUN_MANIFEST)
        doc=json_bytes(raw)
        check(type(doc) is dict and raw==canonical_json(doc) and "classifier-"+sha(raw)[:20]==path.stem,"Classifier hash or format mismatch")
        if doc.get("training_run")==run.id:
            matches.append((path.stem,validate_classifier(doc,run)))
    check(len(matches)==1,"Expected exactly one classifier for this run; fit first or resolve duplicate artifacts")
    return matches[0]


def stage_unseen(review_parent,dataset_parent,report,run,dest,max_galleries=10,*,local_batches=None):
    """Select unlabelled collector groups or explicit local test groups absent from the published dataset.
    Exclude exact source/BMP duplicates and heuristic cross-group matches to training.
    """
    check(type(max_galleries) is int and 1<=max_galleries<=10,"Invalid gallery limit")
    review_parent=directory(review_parent)
    dataset_parent=directory(dataset_parent)
    dest.mkdir()
    known_groups=set(report["groups"])
    exact=set(report["images"]); sources=set(report["sources"])
    training_fingerprints=[]
    manifests={}
    for row in run.rows:
        batch=row["batch"]
        if batch not in manifests:
            manifests[batch]={r["bmp_sha256"]:r for r in load_manifest(dataset_parent/batch,("positive","negative"))["records"]}
        original=manifests[batch][row["bmp_sha256"]]
        training_fingerprints.append(perceptual_hash(verified_image(dataset_parent/batch,original)))
    folders=[]
    if local_batches is not None:
        check(type(local_batches) in (list, tuple) and 1<=len(local_batches)<=max_galleries,
              "Select 1–10 explicit local test batches")
        names=[]
        for name in local_batches:
            valid_id(name,LOCAL_TEST)
            identifier(name)
            check(name not in names,"Duplicate local test batch")
            check(name not in known_groups,"Local test group already labelled; use a genuinely new event")
            names.append(name)
        folders=[directory(review_parent/name) for name in names]
    else:
        for i,folder in enumerate(review_parent.iterdir(),1):
            check(i<=MAX_ARTIFACTS,"Too many review batches")
            if GALLERY.fullmatch(folder.name) and folder.name not in known_groups:
                folders.append(folder)
        folders.sort(key=lambda p:int(p.name[4:]),reverse=True)
    rows=[]; total=0; filtered=0; used=0
    candidate_fingerprints=[]
    for folder in folders:
        if used>=max_galleries or len(rows)>=MAX_REVIEW_IMAGES:
            break
        manifest=load_manifest(folder,("unlabelled",))
        check(manifest["group"]==folder.name,"Review batch and group identifiers must match")
        used+=1
        for position,row in enumerate(manifest["records"],1):
            if len(rows)>=MAX_REVIEW_IMAGES:
                break
            digest=row["bmp_sha256"]; source=row["source_sha256"]
            if digest in exact or source in sources:
                filtered+=1; continue
            blob=verified_image(folder,row)
            fp=perceptual_hash(blob)
            if (any((fp^other).bit_count()<=12 for other in training_fingerprints)
                or any(group!=folder.name and (fp^other).bit_count()<=12 for group,other in candidate_fingerprints)):
                filtered+=1; continue
            total+=len(blob)
            check(total<=MAX_REVIEW_BYTES,"Preview input byte budget exceeded")
            index=len(rows)
            with (dest/f"{index:04d}.bmp").open("xb") as file:
                file.write(blob)
            rows.append({"index":index,"group":folder.name,"photo":position,
                         "bmp_sha256":digest,"width":row["width"],"height":row["height"]})
            exact.add(digest); sources.add(source); candidate_fingerprints.append((folder.name,fp))
    kind = "explicit local-test" if local_batches is not None else "unseen-gallery"
    print(f"[PASS] {len(rows)} {kind} review candidates staged from {used} groups; {filtered} duplicates filtered",flush=True)
    return rows


def preview_report(classifier_id,document,rows,features):
    scored=[]
    for row,vector in zip(rows,feature_rows(features,len(rows))):
        margin=decision(document["coef"],document["intercept"],vector)
        tier="candidate" if margin>=CANDIDATE_MARGIN else "borderline" if margin>=REVIEW_MARGIN else "reject"
        scored.append({**row,"margin":margin,"tier":tier})
    scored.sort(key=lambda x:(-x["margin"],x["group"],x["photo"]))
    return {"schema":1,"purpose":"review-only; no wallpaper changes","classifier_id":classifier_id,
            "training_run":document["training_run"],"preprocess":PREPROCESS,
            "candidate_margin":CANDIDATE_MARGIN,"review_margin":REVIEW_MARGIN,
            "count":len(scored),"ranked":scored}


def load_preview(parent,preview_id,run,classifier_id):
    valid_id(preview_id,re.compile(r"preview-[0-9a-f]{20}"))
    raw=read_regular(directory(parent)/(preview_id+".json"),MAX_RUN_MANIFEST)
    report=json_bytes(raw)
    check(type(report) is dict and raw==canonical_json(report) and "preview-"+sha(raw)[:20]==preview_id,"Preview hash or format mismatch")
    expected={"schema":1,"purpose":"review-only; no wallpaper changes","classifier_id":classifier_id,
              "training_run":run.id,"preprocess":PREPROCESS,"candidate_margin":CANDIDATE_MARGIN,
              "review_margin":REVIEW_MARGIN}
    check(set(report)==set(expected)|{"count","ranked"} and all(report[k]==v for k,v in expected.items()),"Incompatible preview provenance")
    rows=report["ranked"]
    check(type(rows) is list and type(report["count"]) is int and report["count"]==len(rows) and 1<=len(rows)<=MAX_REVIEW_IMAGES,"Invalid preview count")
    ids=set(); digests=set(); positions=set(); trained_groups={r["group"] for r in run.rows}
    trained_hashes={r["bmp_sha256"] for r in run.rows}
    for row in rows:
        check(type(row) is dict and set(row)=={"index","group","photo","bmp_sha256","width","height","margin","tier"},"Invalid preview row fields")
        idx=row["index"]; digest=row["bmp_sha256"]; group=row["group"]; photo=row["photo"]
        check(type(idx) is int and 0<=idx<len(rows) and idx not in ids,"Invalid preview row index")
        check(type(digest) is str and HEX.fullmatch(digest) and digest not in digests and digest not in trained_hashes,"Invalid preview digest")
        check(type(group) is str and (GALLERY.fullmatch(group) or LOCAL_TEST.fullmatch(group)) and group not in trained_groups,"Invalid preview group or training group")
        identifier(group)
        check(type(photo) is int and 1<=photo<=8 and (group,photo) not in positions,"Invalid preview photo number")
        w,h=row["width"],row["height"]
        check(type(w) is int and type(h) is int and 1<=w<=MAX_DIMENSION and 1<=h<=MAX_DIMENSION and w*h<=MAX_OUTPUT_PIXELS,"Unexpected preview dimensions")
        score=fixed_number(row["margin"],1e6)
        tier="candidate" if score>=CANDIDATE_MARGIN else "borderline" if score>=REVIEW_MARGIN else "reject"
        check(row["tier"]==tier,"Preview tier mismatch")
        ids.add(idx); digests.add(digest); positions.add((group,photo))
    check(rows==sorted(rows,key=lambda x:(-x["margin"],x["group"],x["photo"])),"Preview ranking mismatch")
    return report


def preview_validation(report,dataset_parent,dataset_report):
    """Match frozen preview rows by exact canonical digest to independently published labels."""
    known=dataset_report["images"]
    manifests={}
    evaluated=[]; missing=[]
    for row in report["ranked"]:
        result=known.get(row["bmp_sha256"])
        if result is None:
            missing.append((row["group"],row["photo"]))
            continue
        batch,label,group=result
        check(group==row["group"],"Preview label group changed")
        if batch not in manifests:
            manifests[batch]={r["bmp_sha256"]:r for r in load_manifest(dataset_parent/batch,("positive","negative"))["records"]}
        actual=manifests[batch][row["bmp_sha256"]]
        check((actual["width"],actual["height"])==(row["width"],row["height"]),"Preview label dimensions changed")
        evaluated.append((row,label))
    tp=sum(row["tier"]=="candidate" and label=="positive" for row,label in evaluated)
    fp=sum(row["tier"]=="candidate" and label=="negative" for row,label in evaluated)
    fn=sum(row["tier"]!="candidate" and label=="positive" for row,label in evaluated)
    tn=sum(row["tier"]!="candidate" and label=="negative" for row,label in evaluated)
    return {"n":report["count"],"labelled":len(evaluated),"missing":missing,
            "tp":tp,"fp":fp,"fn":fn,"tn":tn,
            "precision":tp/(tp+fp) if tp+fp else None,
            "recall":tp/(tp+fn) if tp+fn else None,
            "complete":not missing}


def validate_published_preview(project,run_id,preview_id):
    data=project/"data"
    parent=data/"dataset"/"batches"
    run=load_run(data/"ml_runs",run_id)
    dataset_report=verify_training_dataset(parent,run,exact=False)
    classifier_id,_=find_classifier(data/"ml_classifiers",run)
    preview=load_preview(data/"ml_previews",preview_id,run,classifier_id)
    result=preview_validation(preview,parent,dataset_report)
    print(f"Preview labels: {result['labelled']}/{result['n']}")
    if not result["complete"]:
        print("INCOMPLETE — no complete held-out precision/recall estimate. Label and publish all scored photos, including rejects.")
        for group,photo in result["missing"]:
            print(f"Missing: {group} photo {photo:02d}")
        return
    precision="n/a" if result["precision"] is None else f"{result['precision']:.3f}"
    recall="n/a" if result["recall"] is None else f"{result['recall']:.3f}"
    print(f"Frozen 0.50 margin | precision={precision} recall={recall} | TP={result['tp']} FP={result['fp']} FN={result['fn']} TN={result['tn']}")
    print("New-group review only; limited sample and heuristic duplicate screening. No wallpaper changes enabled.")
