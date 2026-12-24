"""Read-only visual duplicate screening of verified canonical BMPs.
A heuristic, not evidence of independent provenance or a complete duplicate detector.
Run in a trusted, non-concurrently modified project directory.
"""
import argparse
from dataclasses import dataclass
from pathlib import Path
import sys

from .dataset_review import audit, load_manifest, verified_image
from .dataset import directory
from .security.canonical_bmp import validate_bmp, HEADER_SIZE
from .security import policy

BITS = 144
MAX_IMAGES = 4096
DEFAULT_DISTANCE = 12


def perceptual_hash(blob: bytes) -> int:
    """Horizontal + vertical difference hash on a 9x9 grayscale grid.
    Sample 25 normalized pixel positions in each cell to reduce resize noise.
    Uses only fixed-layout, validated BMP pixels, no general image decoder.
    """
    info = validate_bmp(blob)
    width, height = info.width, info.height
    grid = []
    for y in range(9):
        row = []
        for x in range(9):
            value = 0
            for sy in range(5):
                iy = ((2 * (5*y + sy) + 1) * height) // 90
                offset = HEADER_SIZE + (height - 1 - iy) * info.stride
                for sx in range(5):
                    ix = ((2 * (5*x + sx) + 1) * width) // 90
                    j = offset + 3*ix
                    b, g, r = blob[j:j+3]
                    value += 299*r + 587*g + 114*b
            row.append(value)
        grid.append(row)
    result = 0
    for y in range(9):
        for x in range(8):
            result = (result << 1) | (grid[y][x] > grid[y][x+1])
    for y in range(8):
        for x in range(9):
            result = (result << 1) | (grid[y][x] > grid[y+1][x])
    return result


@dataclass(frozen=True, slots=True)
class Record:
    batch: str
    source: str
    label: str
    group: str
    digest: str
    fingerprint: int


def find_pairs(records, threshold=DEFAULT_DISTANCE):
    if type(threshold) is not int or not 0 <= threshold <= 24:
        raise ValueError('Distance must be an integer from 0 to 24')
    if len(records) > MAX_IMAGES:
        raise ValueError('Image count limit exceeded')
    for i, a in enumerate(records):
        for b in records[i+1:]:
            distance = (a.fingerprint ^ b.fingerprint).bit_count()
            if distance <= threshold:
                yield a, b, distance


def scan(parent):
    parent = directory(parent)  # do not create a missing dataset
    report = audit(parent)
    if len(report['images']) > MAX_IMAGES:
        raise ValueError('Image count limit exceeded')
    records, seen = [], set()
    for folder in sorted(parent.iterdir(), key=lambda p: p.name):
        manifest = load_manifest(folder, ('positive','negative'))
        for row in manifest['records']:
            digest = row['bmp_sha256']
            if digest in seen:
                continue
            seen.add(digest)
            blob = verified_image(folder, row)
            records.append(Record(folder.name, row['source_filename'], row['label'], row['group'], digest, perceptual_hash(blob)))
            del blob
    if not records:
        raise ValueError('Dataset is empty')
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--distance', type=int, default=DEFAULT_DISTANCE)
    args = parser.parse_args()
    if not 0 <= args.distance <= 24:
        parser.error('distance must be 0–24')
    if policy.LIVE_NETWORK_ENABLED or policy.WALLPAPER_ENABLED:
        raise ValueError('Deployment gates must remain disabled')
    parent = Path(__file__).resolve().parents[2] / 'data' / 'dataset' / 'batches'
    records = scan(parent)
    print(f'Scanned {len(records)} verified unique BMPs; dHash distance <= {args.distance}/{BITS}')
    count = cross = conflict = 0
    for a,b,d in find_pairs(records,args.distance):
        count += 1
        diff_group = a.group != b.group
        diff_label = a.label != b.label
        cross += diff_group
        conflict += diff_label
        if count <= 100:
            print(f'[{d:02d}/{BITS}] {a.batch}/{ascii(a.source)} ({a.label}, {a.group})')
            print(f'           {b.batch}/{ascii(b.source)} ({b.label}, {b.group})')
            if diff_group or diff_label:
                print('           REVIEW: ' + ('cross-group ' if diff_group else '') + ('conflicting-label' if diff_label else ''))
    print(f'Candidate pairs: {count}; cross-group: {cross}; conflicting labels: {conflict}')
    if count > 100:
        print('Only first 100 candidate pairs printed; summary counts include all pairs.')
    print('Heuristic only: crops, rotations and other edits may be missed; false matches are possible.')
    print('No labels, files, network settings or wallpaper changed.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError, ValueError, TypeError) as exc:
        print(f'VISUAL AUDIT FAIL: {exc}', file=sys.stderr)
        sys.exit(1)
