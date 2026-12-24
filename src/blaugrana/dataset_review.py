"""Phase 5B: local mixed-batch review and exact-duplicate dataset audit.
No network, raw image decoding in parent, or wallpaper updates.
Run in a trusted, non-concurrently modified project directory.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

from .dataset import Batch, MAX_FILES, collect, directory, identifier, read_regular
from .security.canonical_bmp import MAX_BMP_BYTES, validate_bmp
from .security import policy

MAX_BATCHES = 512
MAX_AUDIT_BYTES = 16 * 1024**3
MAX_MANIFEST = 64 * 1024
HEX = re.compile(r'[0-9a-f]{64}')
RECORD_KEYS = {'source_filename', 'source_sha256', 'bmp_sha256', 'file',
               'width', 'height', 'label', 'group', 'provenance'}
MANIFEST_KEYS = {'schema_version', 'batch_id', 'label', 'group',
                 'input_duplicates_skipped', 'unique_images', 'records'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'Duplicate JSON key')
        result[key] = value
    return result


def load_manifest(folder, labels):
    folder = directory(folder)
    raw = read_regular(folder / 'manifest.json', MAX_MANIFEST)
    try:
        m = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object)
    except (UnicodeError, RecursionError, ValueError) as exc:
        raise ValueError('Invalid manifest JSON') from exc
    require(type(m) is dict and set(m) == MANIFEST_KEYS, 'Unexpected manifest fields')
    require(type(m['schema_version']) is int and m['schema_version'] == 1, 'Unknown manifest schema')
    require(identifier(m['batch_id']) == folder.name, 'Batch ID mismatch')
    require(m['label'] in labels, 'Unexpected batch label')
    group = identifier(m['group'])
    skipped = m['input_duplicates_skipped']
    records = m['records']
    require(type(skipped) is int and 0 <= skipped < MAX_FILES, 'Invalid skip count')
    require(type(records) is list and 1 <= len(records) <= MAX_FILES and len(records)+skipped <= MAX_FILES, 'Invalid record count')
    sources, hashes = set(), set()
    for row in records:
        require(type(row) is dict and set(row) == RECORD_KEYS, 'Unexpected record fields')
        require(row['label'] == m['label'] and row['group'] == group, 'Record label/group mismatch')
        name = row['source_filename']
        require(type(name) is str and 0 < len(name) <= 255 and not any(c in name for c in ('/', '\\', ':', '\0')) and name not in ('.','..'), 'Invalid source filename')
        require(row['provenance'] == 'user-supplied-local-file', 'Unexpected provenance')
        for field in ('source_sha256','bmp_sha256'):
            require(type(row[field]) is str and HEX.fullmatch(row[field]), 'Invalid digest')
        require(row['source_sha256'] not in sources, 'Duplicate source in batch')
        sources.add(row['source_sha256']); hashes.add(row['bmp_sha256'])
        require(row['file'] == row['bmp_sha256'] + '.bmp', 'Noncanonical image filename')
        require(type(row['width']) is int and type(row['height']) is int, 'Invalid dimension type')
    require(type(m['unique_images']) is int and m['unique_images'] == len(hashes), 'Image count mismatch')
    return m


def verified_image(folder, row):
    # The filename is derived again from the already-validated digest.
    digest = row['bmp_sha256']
    require(type(digest) is str and HEX.fullmatch(digest), 'Invalid BMP digest')
    blob = read_regular(folder / (digest + '.bmp'), MAX_BMP_BYTES)
    require(hashlib.sha256(blob).hexdigest() == digest, 'BMP hash mismatch')
    info = validate_bmp(blob)
    require((info.width, info.height) == (row['width'], row['height']), 'BMP dimension mismatch')
    return blob


def audit(parent):
    """Verify every referenced BMP, streaming batches; reject cross-batch duplicates."""
    parent = directory(parent, create=True)
    sources, images, groups = {}, {}, {}
    counts = {'positive': 0, 'negative': 0}
    total, batches, records = 0, 0, 0
    for folder in parent.iterdir():
        batches += 1
        require(batches <= MAX_BATCHES, 'Too many dataset batches')
        folder = directory(folder)
        m = load_manifest(folder, ('positive','negative'))
        label, group = m['label'], m['group']
        local_images = set()
        for row in m['records']:
            records += 1
            source, bmp = row['source_sha256'], row['bmp_sha256']
            require(source not in sources, 'Duplicate source across dataset batches')
            sources[source] = (folder.name, label, group)
            if bmp in images:
                require(images[bmp] == (folder.name, label, group), 'Duplicate canonical BMP across batches (possible leakage)')
            # Verify each record including its asserted dimensions, without caching large images.
            blob = verified_image(folder, row)
            total += len(blob)
            require(total <= MAX_AUDIT_BYTES, 'Dataset audit byte budget exceeded')
            del blob
            if bmp not in local_images:
                images[bmp] = (folder.name, label, group)
                local_images.add(bmp)
                counts[label] += 1
                groups.setdefault(group, set()).add(label)
    return {'sources': sources, 'images': images, 'counts': counts, 'groups': groups,
            'batches': batches, 'records': records, 'bytes': total}


def parse_items(value):
    require(type(value) is str and re.fullmatch(r'[1-8](?:,[1-8]){0,7}', value), 'Use comma-separated indices 1–8')
    numbers = [int(x) for x in value.split(',')]
    require(len(numbers) == len(set(numbers)), 'Repeated item index')
    return numbers


def review_page(folder):
    folder = directory(folder)
    manifest = load_manifest(folder, ('unlabelled',))
    cards = []
    for n, row in enumerate(manifest['records'], 1):
        verified_image(folder, row)
        # Only numeric values and validated lowercase hex filenames enter HTML.
        cards.append(f'<figure><img src="{row["bmp_sha256"]}.bmp" alt="Photo {n}">'
                     f'<figcaption>Photo {n} · {row["width"]} × {row["height"]}</figcaption></figure>')
    html = '''<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src 'self' file:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>BlaugranaAI local review</title><style>
body{font:16px system-ui;background:#101624;color:#f5f5f5;margin:32px} h1{color:#f5d477}
main{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:20px}
figure{margin:0;background:#1f293b;padding:12px;border-radius:8px}img{width:100%;height:280px;object-fit:contain}figcaption{text-align:center;padding:10px;font-weight:bold}
</style></head><body><h1>BlaugranaAI — label by photo number</h1>
<p>Positive: preferred style. Negative: unwanted style. Omit uncertain photos. No scripts or external resources.</p><main>''' + ''.join(cards) + '</main></body></html>\n'
    path = folder / 'review.html'
    # Do not overwrite any existing path, including a symlink.
    with path.open('x', encoding='utf-8') as f:
        f.write(html)
    return path


def prepare(inbox, review_parent, batch_id, group):
    batch_id, group = identifier(batch_id), identifier(group)
    review_parent = directory(review_parent, create=True)
    require(not (review_parent / batch_id).exists(), 'Review already exists')
    photos, skipped = collect(inbox / batch_id)
    # Import Windows-native code only for preparation. Reuse tested sanitizer.
    from .security.dataset_ingest import sanitize_batch
    batch = Batch('positive', group, batch_id)  # temporary in-memory placeholder only
    sanitize_batch(photos, batch)
    batch.label = 'unlabelled'
    for row in batch.records:
        row['label'] = 'unlabelled'
    folder = batch.publish(review_parent, skipped)
    page = review_page(folder)
    return folder, page


def commit(review_folder, dataset_parent, output_id, label, items):
    require(label in ('positive','negative'), 'Invalid target label')
    output_id = identifier(output_id)
    review_folder = directory(review_folder)
    m = load_manifest(review_folder, ('unlabelled',))
    require(type(items) is list and len(items) == len(set(items)) and len(items)>0, 'Invalid selection')
    require(all(type(i) is int and 1 <= i <= len(m['records']) for i in items), 'Item outside review')
    parent = directory(dataset_parent, create=True)
    require(not (parent / output_id).exists(), 'Output batch already exists')
    known = audit(parent)
    require(known['batches'] < MAX_BATCHES, 'Dataset batch limit')
    result = Batch(label, m['group'], output_id)
    for i in items:
        row = dict(m['records'][i-1]); source, digest = row['source_sha256'], row['bmp_sha256']
        require(source not in known['sources'] and source not in result.sources, f'Photo {i}: duplicate source already labelled')
        require(digest not in known['images'] and digest not in result.images, f'Photo {i}: duplicate reconstructed image already labelled')
        blob = verified_image(review_folder, row)
        row['label'] = label
        result.records.append(row); result.sources.add(source); result.images[digest] = blob
        result.total += len(blob)
    require(known['bytes'] + result.total <= MAX_AUDIT_BYTES, 'Dataset audit byte budget exceeded')
    # All checks before publishing; existing Batch never overwrites a directory.
    return result.publish(parent)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='command', required=True)
    prep = sub.add_parser('prepare'); prep.add_argument('--batch', required=True, type=identifier); prep.add_argument('--group', required=True, type=identifier)
    c = sub.add_parser('commit'); c.add_argument('--batch', required=True, type=identifier); c.add_argument('--output', required=True, type=identifier); c.add_argument('--label', required=True, choices=('positive','negative')); c.add_argument('--items', required=True, type=parse_items)
    sub.add_parser('audit')
    args = p.parse_args()
    require(not policy.LIVE_NETWORK_ENABLED and not policy.WALLPAPER_ENABLED, 'Deployment gates must remain disabled')
    data = Path(__file__).resolve().parents[2] / 'data'
    dataset, reviews = data / 'dataset' / 'batches', data / 'review'
    if args.command == 'prepare':
        folder, page = prepare(data / 'inbox', reviews, args.batch, args.group)
        print(f'Review ready: {page}\nNo training records published. Open the local HTML manually.')
    elif args.command == 'commit':
        dest = commit(reviews / args.batch, dataset, args.output, args.label, args.items)
        print(f'Published {len(args.items)} labelled images: {dest}')
    else:
        report = audit(dataset)
        print(f"Dataset audit PASS: {report['batches']} batches, {report['records']} records, {len(report['images'])} unique BMPs")
        for label in ('positive','negative'):
            print(f"{label}: {report['counts'][label]} images; {sum(label in labels for labels in report['groups'].values())} groups")
        print(f"Total groups: {len(report['groups'])}. Exact duplicates checked; near-duplicates not checked.")
    print('No network, training or wallpaper changes performed.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError, ValueError, TypeError) as exc:
        print(f'PHASE 5B FAIL: {exc}', file=sys.stderr)
        sys.exit(1)
