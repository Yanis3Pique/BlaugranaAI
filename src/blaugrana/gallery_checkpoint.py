"""Bounded local checkpoint of complete, verified canonical gallery inputs.
No remote source bytes, executable data, network requests or wallpaper changes.
"""
from pathlib import Path
import os
import re
import shutil
import tempfile

from .dataset import directory, read_regular
from .gallery_input import GalleryImage, validate_image, require, sha, MAX_SCAN_PHOTOS
from .gallery_slides import Inventory, inventory_document, validate_inventory_document
from .ml_classifier import canonical_json, json_bytes, MAX_REVIEW_BYTES
from .security.canonical_bmp import MAX_BMP_BYTES

MAX_CHECKPOINTS=2
MAX_MANIFEST_BYTES=128*1024
IDENTITY=re.compile(r"fcb-[1-9][0-9]{0,14}-[a-f0-9]{64}")


def _identity(inv):
    require(type(inv) is Inventory,"Invalid checkpoint inventory")
    name=f"fcb-{inv.gallery_id}-{inv.digest}"
    require(IDENTITY.fullmatch(name) is not None,"Invalid checkpoint ID")
    return name


def _root(parent,create=False):
    parent=directory(parent,create=create)
    for count,p in enumerate(parent.iterdir(),1):
        require(count<=MAX_CHECKPOINTS and IDENTITY.fullmatch(p.name) is not None,
                "Unexpected or excessive checkpoint entries; stop and inspect")
        directory(p)
    return parent


def _metadata(item):
    return {k:getattr(item,k) for k in ("group","photo","asset","source_sha256",
                                       "bmp_sha256","width","height")}


def _verify_sequence(inv,items):
    require(type(items) in (tuple,list) and 1<=len(items)==len(inv.photos)<=MAX_SCAN_PHOTOS,
            "Incomplete checkpoint sequence")
    total=0
    for pos,(item,photo) in enumerate(zip(items,inv.photos),1):
        validate_image(item)
        require(item.group=="fcb-"+inv.gallery_id and item.photo==pos and item.asset==photo.asset_id
                and (item.width,item.height)==(photo.width,photo.height),
                "Checkpoint item does not match gallery inventory")
        total+=len(item.bmp)
        require(total<=MAX_REVIEW_BYTES,"Checkpoint BMP budget exceeded")
    return total


def load_checkpoint(parent,inv):
    parent=Path(parent)
    if not parent.exists() and not parent.is_symlink():
        return None
    parent=_root(parent)
    dest=parent/_identity(inv)
    if not dest.exists() and not dest.is_symlink():
        return None
    dest=directory(dest)
    raw=read_regular(dest/"manifest.json",MAX_MANIFEST_BYTES)
    manifest=json_bytes(raw)
    require(type(manifest) is dict and set(manifest)=={"schema","inventory","rows","manifest_sha256"}
            and manifest["schema"]==1 and raw==canonical_json(manifest),
            "Malformed checkpoint manifest")
    payload={k:v for k,v in manifest.items() if k!="manifest_sha256"}
    require(sha(canonical_json(payload))==manifest["manifest_sha256"],"Checkpoint manifest hash mismatch")
    saved=validate_inventory_document(manifest["inventory"],inv.gallery_id)
    require(saved==inv,"Checkpoint inventory mismatch")
    rows=manifest["rows"]
    require(type(rows) is list and 1<=len(rows)==len(inv.photos)<=MAX_SCAN_PHOTOS,
            "Invalid checkpoint record count")
    expected={"manifest.json"}
    items=[]
    total=0
    for index,row in enumerate(rows):
        require(type(row) is dict and set(row)=={"group","photo","asset","source_sha256","bmp_sha256","width","height"},
                "Invalid checkpoint record")
        name=f"{index:04d}.bmp"
        expected.add(name)
        blob=read_regular(dest/name,MAX_BMP_BYTES)
        total+=len(blob)
        require(total<=MAX_REVIEW_BYTES,"Checkpoint byte budget exceeded")
        items.append(GalleryImage(**row,bmp=blob))
    require({x.name for x in dest.iterdir()}==expected,"Unexpected checkpoint file inventory")
    _verify_sequence(inv,items)
    return items


def save_checkpoint(parent,inv,items):
    _verify_sequence(inv,items)
    parent=_root(parent,create=True)
    dest=parent/_identity(inv)
    if dest.exists() or dest.is_symlink():
        require(load_checkpoint(parent,inv)==list(items),"Existing checkpoint conflicts")
        return dest
    require(len(list(parent.iterdir()))<MAX_CHECKPOINTS,
            "Checkpoint store limit reached; finish existing scans first")
    payload={"schema":1,"inventory":inventory_document(inv),"rows":[_metadata(item) for item in items]}
    manifest={**payload,"manifest_sha256":sha(canonical_json(payload))}
    tmp=Path(tempfile.mkdtemp(prefix=".checkpoint-",dir=parent))
    try:
        for i,item in enumerate(items):
            with (tmp/f"{i:04d}.bmp").open("xb") as file:
                file.write(item.bmp)
        with (tmp/"manifest.json").open("xb") as file:
            file.write(canonical_json(manifest))
        require(not dest.exists() and not dest.is_symlink(),"Checkpoint path appeared concurrently")
        os.rename(tmp,dest)
    except BaseException:
        if tmp.exists():
            shutil.rmtree(tmp)
        raise
    require(load_checkpoint(parent,inv)==list(items),"Checkpoint write verification failed")
    return dest


def discard_checkpoint(parent,inv):
    # Revalidate the exact checkpoint before removing only our own folder.
    require(load_checkpoint(parent,inv) is not None,"Completed checkpoint missing")
    path=directory(directory(parent)/_identity(inv))
    shutil.rmtree(path)
