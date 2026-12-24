"""Phase 5A: bounded local dataset batches; no image decoder or networking here."""
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import shutil
from .security.canonical_bmp import validate_bmp, MAX_BMP_BYTES
from .security.policy import LIMITS

MAX_FILES = 8
MAX_INPUT_TOTAL = 100 * 1024 * 1024
MAX_OUTPUT_TOTAL = MAX_FILES * MAX_BMP_BYTES
EXTENSIONS = {'.jpg', '.jpeg', '.png', '.webp'}


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', value):
        raise ValueError('Use a lowercase identifier of 1–48 ASCII characters')
    if value.split('.')[0] in {'con','prn','aux','nul',*(f'com{i}' for i in range(10)),*(f'lpt{i}' for i in range(10))}:
        raise ValueError('Reserved Windows identifier')
    return value


def directory(path, create=False):
    # Reject junctions and symlinks in existing path components. Assumes no
    # hostile concurrent process with the same user privileges.
    path = Path(path).absolute()
    for p in (*reversed(path.parents), path):
        if create and not p.exists():
            p.mkdir(exist_ok=False)
        info = p.lstat()
        if p.is_symlink() or getattr(info, 'st_file_attributes', 0) & 0x400 or not stat.S_ISDIR(info.st_mode):
            raise ValueError('Non-directory or reparse path component')
    return path


def read_regular(path, limit):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or getattr(info, 'st_file_attributes', 0) & 0x400:
        raise ValueError('Not a regular single-link file')
    if not 0 < info.st_size <= limit:
        raise ValueError('File size outside policy')
    with path.open('rb') as f:
        data = f.read(limit + 1)
    if len(data) != info.st_size or len(data) > limit:
        raise ValueError('File size changed')
    return data


@dataclass(frozen=True, slots=True)
class InputPhoto:
    name: str
    digest: str
    data: bytes


def collect(folder):
    folder = directory(folder)
    paths = []
    for p in folder.iterdir():
        if len(paths) >= MAX_FILES:
            raise ValueError('Batch has more than eight entries')
        if p.suffix.lower() not in EXTENSIONS:
            raise ValueError('Unexpected entry in batch folder')
        paths.append(p)
    if not paths:
        raise ValueError('Empty batch')
    photos, seen, total, duplicates = [], set(), 0, 0
    for p in sorted(paths, key=lambda x: x.name):
        data = read_regular(p, min(LIMITS.max_image_bytes, MAX_INPUT_TOTAL - total))
        total += len(data)
        digest = hashlib.sha256(data).hexdigest()
        if digest in seen:
            duplicates += 1
            continue
        seen.add(digest)
        photos.append(InputPhoto(p.name, digest, data))
    return photos, duplicates


class Batch:
    def __init__(self, label, group, batch_id):
        if label not in ('positive', 'negative'):
            raise ValueError('Invalid label')
        self.label, self.group, self.batch_id = label, identifier(group), identifier(batch_id)
        self.images = {}
        self.records = []
        self.sources = set()
        self.total = 0

    def add(self, photo, bmp):
        if len(self.records) >= MAX_FILES:
            raise ValueError('Batch record limit')
        if hashlib.sha256(photo.data).hexdigest() != photo.digest or photo.digest in self.sources:
            raise ValueError('Invalid or duplicate source digest')
        info = validate_bmp(bmp)
        digest = hashlib.sha256(bmp).hexdigest()
        if digest not in self.images:
            if self.total + len(bmp) > MAX_OUTPUT_TOTAL:
                raise ValueError('Output budget exceeded')
            self.images[digest] = bmp
            self.total += len(bmp)
        self.sources.add(photo.digest)
        self.records.append({'source_filename': photo.name, 'source_sha256': photo.digest,
            'bmp_sha256': digest, 'file': digest + '.bmp', 'width': info.width,
            'height': info.height, 'label': self.label, 'group': self.group,
            'provenance': 'user-supplied-local-file'})

    def publish(self, parent, input_duplicates=0):
        if not self.records:
            raise ValueError('Empty output batch')
        # Never replace an existing batch. A manifest is written last; a batch
        # without a manifest must not be used by training code.
        dest = directory(parent, create=True) / self.batch_id
        dest.mkdir(exist_ok=False)
        try:
            for digest, blob in self.images.items():
                with (dest / (digest + '.bmp')).open('xb') as f:
                    f.write(blob)
            manifest = {'schema_version': 1, 'batch_id': self.batch_id,
                'label': self.label, 'group': self.group, 'input_duplicates_skipped': input_duplicates,
                'unique_images': len(self.images), 'records': self.records}
            with (dest / 'manifest.tmp').open('x', encoding='utf-8') as f:
                json.dump(manifest, f, indent=2, ensure_ascii=True)
                f.write('\n')
            os.replace(dest / 'manifest.tmp', dest / 'manifest.json')
        except BaseException:
            shutil.rmtree(dest)
            raise
        return dest
