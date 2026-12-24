"""Dataset snapshot, feature protocol, metrics and publication (stdlib only)."""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import struct
import tempfile

from .dataset import directory
from .dataset_review import audit, load_manifest, verified_image
from .near_duplicate_audit import Record, perceptual_hash, find_pairs
from .security.ml_pinned_stage import MODEL_SHA, MANIFEST_SHA, DIM

MAX_IMAGES = 256
MAX_INPUT_TOTAL = 2 * 1024**3
MIN_GROUPS_PER_CLASS = 2
PREPROCESS = "rgb24-letterbox-224-bicubic-imagenet-v1"
SCHEMA = 1
# Fixed exploratory decision cutoffs, NOT tuned or deployment thresholds.
METHODS = (
    ("logistic", "balanced L2 logistic regression C=1", (0.5, 0.7, 0.8, 0.9)),
    ("linear-svm", "balanced LinearSVC C=1", (0.0, 0.25, 0.5, 1.0)),
    ("knn", "5-neighbor cosine distance-weighted", (0.5, 0.7, 0.8, 0.9)),
)


def stage_dataset(parent, dest):
    """Audit the original, copy only validated canonical BMP snapshots; no labels guessed."""
    parent = directory(parent)
    report = audit(parent)
    if not 2 <= len(report["images"]) <= MAX_IMAGES:
        raise ValueError(f"Dataset must contain 2–{MAX_IMAGES} unique images")
    if report["bytes"] > MAX_INPUT_TOTAL:
        raise ValueError("Dataset snapshot exceeds byte budget")
    if any(sum(label in gs for gs in report["groups"].values()) < MIN_GROUPS_PER_CLASS
           for label in ("positive", "negative")):
        raise ValueError("Need at least two groups containing each class")
    dest.mkdir()
    rows, hashes, fingerprints = [], set(), []
    total = 0
    for folder in sorted(parent.iterdir(), key=lambda p:p.name):
        manifest = load_manifest(folder, ("positive", "negative"))
        for row in manifest["records"]:
            digest = row["bmp_sha256"]
            if digest in hashes:
                continue
            if len(rows) >= MAX_IMAGES or report["images"].get(digest) != (folder.name, row["label"], row["group"]):
                raise ValueError("Dataset changed after audit")
            blob = verified_image(folder, row)
            total += len(blob)
            if total > MAX_INPUT_TOTAL:
                raise ValueError("Dataset snapshot byte budget exceeded")
            index = len(rows)
            fingerprints.append(Record(folder.name, row["source_filename"], row["label"],
                                       row["group"], digest, perceptual_hash(blob)))
            with (dest / f"{index:04d}.bmp").open("xb") as file:
                file.write(blob)
            rows.append({"index":index, "bmp_sha256":digest, "batch":folder.name,
                         "group":row["group"], "label":row["label"],
                         "width":row["width"], "height":row["height"]})
            hashes.add(digest)
    if hashes != set(report["images"]):
        raise ValueError("Dataset changed after audit")
    pairs = list(find_pairs(fingerprints))
    if any(a.group != b.group or a.label != b.label for a,b,_ in pairs):
        raise ValueError("Potential cross-group or conflicting-label near-duplicate: review before ML")
    print(f"[PASS] {len(rows)} unique verified BMPs staged ({total/1024**2:.1f} MiB); {len(pairs)} same-group near-duplicate candidates", flush=True)
    return rows


def labels_groups(rows):
    if not 2 <= len(rows) <= MAX_IMAGES:
        raise ValueError("Unexpected row count")
    names = sorted({row["group"] for row in rows})
    groups = {name:i for i,name in enumerate(names)}
    if any(row["index"] != i or row["label"] not in ("positive","negative")
           for i,row in enumerate(rows)):
        raise ValueError("Invalid row index or label")
    labels = [int(row["label"]=="positive") for row in rows]
    group_ids = [groups[row["group"]] for row in rows]
    for label in (0,1):
        if len({g for y,g in zip(labels,group_ids) if y==label}) < MIN_GROUPS_PER_CLASS:
            raise ValueError("Insufficient independent groups for grouped CV")
    return labels, group_ids


def training_metadata(rows):
    labels, groups = labels_groups(rows)
    return struct.pack(f"<{len(rows)}B{len(rows)}H", *labels, *groups)


def validate_feature_matrix(blob, count):
    if not 2 <= count <= MAX_IMAGES or len(blob) != count * DIM * 4:
        raise ValueError("Feature matrix length mismatch")
    for vector in struct.iter_unpack(f"<{DIM}f", blob):
        if not all(math.isfinite(x) for x in vector):
            raise ValueError("Nonfinite feature")
        if abs(math.sqrt(math.fsum(x*x for x in vector)) - 1) > 1e-4:
            raise ValueError("Feature vector norm mismatch")
    return blob


def validate_scores(blob, count):
    if not 2 <= count <= MAX_IMAGES or len(blob) != len(METHODS)*count*8:
        raise ValueError("Score matrix length mismatch")
    values = struct.unpack(f"<{len(METHODS)*count}d", blob)
    rows = [values[i*count:(i+1)*count] for i in range(len(METHODS))]
    for i, scores in enumerate(rows):
        if not all(math.isfinite(x) and abs(x) <= 1e6 for x in scores):
            raise ValueError("Invalid score")
        if i != 1 and not all(0 <= x <= 1 for x in scores):
            raise ValueError("Invalid probability-like score")
    return rows


def metrics(labels, scores, threshold):
    if len(labels) != len(scores) or set(labels) != {0,1}:
        raise ValueError("Invalid labels or scores")
    tp = sum(y==1 and s>=threshold for y,s in zip(labels,scores))
    fp = sum(y==0 and s>=threshold for y,s in zip(labels,scores))
    fn = sum(labels)-tp
    tn = len(labels)-sum(labels)-fp
    precision = tp/(tp+fp) if tp+fp else None
    recall = tp/(tp+fn)
    specificity = tn/(tn+fp)
    return {"threshold":threshold, "tp":tp, "fp":fp, "fn":fn, "tn":tn,
            "precision":precision, "recall":recall,
            "f1":2*tp/(2*tp+fp+fn), "accuracy":(tp+tn)/len(labels),
            "balanced_accuracy":(recall+specificity)/2}


def average_precision(labels, scores):
    """Non-interpolated AP; group tied scores before accumulating precision."""
    if len(labels) != len(scores) or set(labels) != {0,1}:
        raise ValueError("Invalid labels or scores")
    pairs = sorted(zip(scores,labels), reverse=True)
    positive = sum(labels)
    tp = seen = 0
    ap = 0.0
    i = 0
    while i < len(pairs):
        j = i
        new_tp = 0
        while j < len(pairs) and pairs[j][0] == pairs[i][0]:
            new_tp += pairs[j][1]
            j += 1
        tp += new_tp
        seen += j-i
        ap += new_tp/positive * tp/seen
        i = j
    return ap


def summarize(rows, score_blob):
    labels, groups = labels_groups(rows)
    score_matrix = validate_scores(score_blob,len(rows))
    return {"scheme":"leave-one-group-out", "held_out_groups":len(set(groups)),
            "n":len(rows), "positive":sum(labels), "negative":len(rows)-sum(labels),
            "baseline_all_negative_accuracy":1-sum(labels)/len(labels),
            "methods":[{"name":name, "description":description,
                        "average_precision":average_precision(labels,scores),
                        "thresholds":[metrics(labels,scores,t) for t in thresholds]}
                       for (name,description,thresholds),scores in zip(METHODS,score_matrix)],
            "warning":"Exploratory pooled out-of-fold results. Scores are not calibrated; no threshold or final classifier selected."}


def canonical_json(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False)+"\n").encode("ascii")


def publish(parent, rows, feature_blob, score_blob):
    validate_feature_matrix(feature_blob,len(rows))
    report = summarize(rows,score_blob)
    metadata = {"schema":SCHEMA, "preprocess":PREPROCESS, "model_sha256":MODEL_SHA,
                "wheel_manifest_sha256":MANIFEST_SHA, "dimension":DIM, "feature_dtype":"<f4",
                "score_dtype":"<f8", "score_order":[x[0] for x in METHODS],
                "rows":rows}
    run_id = "run-"+hashlib.sha256(canonical_json(metadata)).hexdigest()[:20]
    metadata.update({"features_sha256":hashlib.sha256(feature_blob).hexdigest(),
                     "scores_sha256":hashlib.sha256(score_blob).hexdigest(),
                     "report_sha256":hashlib.sha256(canonical_json(report)).hexdigest()})
    parent = directory(parent,create=True)
    dest = parent / run_id
    if dest.exists():
        raise ValueError(f"Run already exists: {run_id}; no overwrite")
    temp = Path(tempfile.mkdtemp(prefix=".ml-run-",dir=parent))
    try:
        for name,data in (("features.f32",feature_blob),("scores.f64",score_blob),
                          ("evaluation.json",canonical_json(report)),("manifest.json",canonical_json(metadata))):
            with (temp/name).open("xb") as f:
                f.write(data)
        # Windows rename refuses an existing destination; assume trusted nonconcurrent project.
        if dest.exists():
            raise ValueError("Run appeared concurrently; no overwrite")
        os.rename(temp,dest)
    except BaseException:
        shutil.rmtree(temp)
        raise
    print(f"ML run: {dest}")
    print(f"{report['n']} images; {report['positive']} positive; {report['held_out_groups']} held-out groups")
    print(f"All-negative accuracy baseline: {report['baseline_all_negative_accuracy']:.1%}")
    for method in report["methods"]:
        print(f"\n{method['name']} | pooled OOF AP={method['average_precision']:.4f}")
        for m in method["thresholds"]:
            precision = "n/a" if m["precision"] is None else f"{m['precision']:.3f}"
            print(f" threshold {m['threshold']:.2f} | precision={precision} recall={m['recall']:.3f} F1={m['f1']:.3f} | TP={m['tp']} FP={m['fp']} FN={m['fn']} TN={m['tn']}")
    return dest
