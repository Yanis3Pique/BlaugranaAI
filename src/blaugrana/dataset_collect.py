"""Opt-in dataset collection, no labels or wallpaper changes. Single writer only."""
import argparse
import hashlib
from pathlib import Path
import sys
import time
from . import dataset as ds, dataset_review as rev
from .gallery_discovery import _candidate
from .security import policy
from .security.collector_worker import CollectionTimeout


def select_galleries(urls, limit):
    # Prefer match galleries; reserve room for varied hard negatives.
    candidates = [_candidate(u) for u in urls]
    candidates = [g for g in candidates if g is not None]
    matches = [g for g in candidates if any(t in g.slug.split('-') for t in ('win','victory','comeback','v','versus','draw','defeat','pictures')) and not any(t in g.slug.split('-') for t in ('training','session','preparations','ahead','recovery','workout'))]
    remaining = [g for g in candidates if g not in matches]
    chosen = matches[:max(1,limit-2)] + remaining[:2]
    return (chosen + [g for g in candidates if g not in chosen])[:limit]


def collect_with_retry(launch, task, endpoint=None):
    """Retry only an explicit network timeout, once, in a fresh sandbox."""
    for attempt in range(2):
        try:
            return launch(True, task, endpoint) if endpoint is not None else launch(True, task)
        except CollectionTimeout:
            if attempt == 1:
                raise
            print('[WARN] Network timeout; retrying once after 3 seconds', flush=True)
            time.sleep(3)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--collect',action='store_true',help='Explicit permission to make live HTTP requests')
    p.add_argument('--authorized-use',action='store_true',help='Confirm you have permission to retrieve and process these photos')
    p.add_argument('--galleries',type=int,default=10,choices=range(1,11),metavar='1-10')
    args = p.parse_args()
    if not args.collect or not args.authorized_use: p.error('Both --collect and --authorized-use required')
    if sys.platform != 'win32': p.error('64-bit Windows required')
    if policy.LIVE_NETWORK_ENABLED or policy.WALLPAPER_ENABLED: p.error('Leave production gates disabled')
    from .security.collector_launcher import trial_profile
    root = Path(__file__).resolve().parents[2]
    inbox = ds.directory(root/'data'/'inbox',create=True)
    reviews = ds.directory(root/'data'/'review',create=True)
    parent = ds.directory(root/'data'/'dataset'/'batches',create=True)
    known = set(rev.audit(parent)['sources'])
    # Respect the existing review data, too. Never overwrite or re-import existing batches.
    for folder in reviews.iterdir():
        if folder.is_dir():
            manifest = rev.load_manifest(ds.directory(folder),('unlabelled',))
            known.update(row['source_sha256'] for row in manifest['records'])
    urls = collect_with_retry(trial_profile,'index')
    urls = [u for u in urls if not (inbox / ('fcb-'+_candidate(u).gallery_id)).exists() and not (reviews / ('fcb-'+_candidate(u).gallery_id)).exists()]
    galleries = select_galleries(urls,args.galleries)
    count=0
    timed_out=[]
    if not galleries: print("No uncollected galleries found on the current index.")
    for g in galleries:
        group=ds.identifier('fcb-'+g.gallery_id)
        if (inbox/group).exists() or (reviews/group).exists():
            print(f'[SKIP] Existing gallery {group}; no overwrite',flush=True); continue
        print(f'[INFO] {g.slug} ({group})',flush=True)
        # Only a twice-timed-out gallery may be skipped. All other failures,
        # including HTTP denials, sandbox and cleanup failures, stop the run.
        try:
            photos = collect_with_retry(trial_profile,'gallery',g.url)
        except CollectionTimeout:
            timed_out.append(group)
            print(f'[SKIP] {group}: network timeout after two attempts; continuing',flush=True)
            continue
        unique=[]
        for name, blob in photos:
            digest=hashlib.sha256(blob).hexdigest()
            if digest not in known:
                known.add(digest); unique.append((name,blob))
        if not unique: print('[SKIP] All original bytes already known',flush=True); continue
        folder=inbox/group
        folder.mkdir(exist_ok=False)
        for name,blob in unique:
            with (folder/name).open('xb') as f: f.write(blob)
        rev.prepare(inbox,reviews,group,group)
        count+=len(unique)
        print(f'[PASS] {group}: {len(unique)} photos sent to review',flush=True)
    print(f'Collection complete: {count} new source photos prepared for review. No labels or wallpaper changed.')
    if timed_out: print('Timed-out galleries (eligible for later retry): ' + ', '.join(timed_out))
    print('Open the dataset GUI and select the fcb-... batches.')

if __name__ == '__main__':
    try: main()
    except Exception as exc:
        print(f'COLLECTION STOPPED: {ascii(str(exc))}',file=sys.stderr)
        sys.exit(1)
