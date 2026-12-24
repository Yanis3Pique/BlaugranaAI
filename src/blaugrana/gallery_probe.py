"""One-gallery live resolution smoke test: inventory + at most four photos.
No training records or wallpapers saved.
"""
import argparse
import hashlib
import sys

from .dataset import Batch, InputPhoto
from .gallery_discovery import _candidate
from .gallery_slides import validate_inventory_document, inventory_page
from .security import policy


def probe(url, launch, sanitize):
    gallery=_candidate(url)
    if gallery is None or url!=gallery.url:
        raise ValueError("Exact canonical first-team gallery URL required")
    document=launch(True,"gallery-inventory",gallery.url)
    inv=validate_inventory_document(document,gallery.gallery_id)
    print(f"[PASS] Gallery {inv.gallery_id}: {inv.slides} slides; "
          f"{inv.portraits} portrait-marked excluded; {len(inv.photos)} desktop variants")
    print(f"Inventory SHA-256: {inv.digest}")
    if not inv.photos:
        print("No eligible landscape variants; no images requested.")
        return []
    expected=inventory_page(inv,0)
    photos=launch(True,"gallery-page",gallery.url,offset=0,inventory=document)
    if len(photos)!=len(expected):
        raise ValueError("Missing or excessive probe photos")
    inputs=[]
    for (name,blob),candidate in zip(photos,expected):
        if name.rsplit(".",1)[0]!=candidate.asset_id or len(blob)==0:
            raise ValueError("Probe asset mismatch")
        inputs.append(InputPhoto(name,hashlib.sha256(blob).hexdigest(),blob))
    group="fcb-"+gallery.gallery_id
    batch=Batch("positive",group,group)  # temporary, never published or used for training
    sanitize(inputs,batch)
    if len(batch.records)!=len(expected):
        raise ValueError("Probe decoder did not produce all expected images")
    for pos,(row,candidate) in enumerate(zip(batch.records,expected),1):
        if (row["width"],row["height"])!=(candidate.width,candidate.height):
            raise ValueError(f"Image {pos}: decoded dimensions differ from fullscreen hint")
        print(f"[PASS] Fullscreen photo {pos}: {row['width']}x{row['height']}")
    return batch.records


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gallery",required=True)
    parser.add_argument("--probe",action="store_true")
    parser.add_argument("--authorized-use",action="store_true")
    args=parser.parse_args()
    if not args.probe or not args.authorized_use:
        parser.error("Both --probe and --authorized-use required")
    if policy.LIVE_NETWORK_ENABLED or policy.WALLPAPER_ENABLED:
        parser.error("Production gates must stay disabled")
    if sys.platform!="win32":
        parser.error("64-bit Windows required")
    from .security.collector_launcher import trial_profile
    from .security.dataset_ingest import sanitize_batch
    records=probe(args.gallery,trial_profile,sanitize_batch)
    print(f"PHASE 7C PROBE PASS — {len(records)} images verified; no labels, dataset or wallpaper changed.")


if __name__=="__main__":
    try:
        main()
    except Exception as exc:
        print(f"PHASE 7C STOPPED: {ascii(str(exc))}",file=sys.stderr)
        sys.exit(1)
