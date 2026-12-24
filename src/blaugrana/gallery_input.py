"""Stable shared gallery input type; independent of the command-line entry module."""
from dataclasses import dataclass
import hashlib
import re
from .security.canonical_bmp import validate_bmp

MAX_SCAN_PHOTOS=48
HEX=re.compile(r"[0-9a-f]{64}")
ASSET=re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
GROUP=re.compile(r"fcb-[1-9][0-9]{0,14}")

def require(condition,message):
    if not condition:
        raise ValueError(message)

def sha(blob):
    return hashlib.sha256(blob).hexdigest()

@dataclass(frozen=True,slots=True)
class GalleryImage:
    group:str
    photo:int
    asset:str
    source_sha256:str
    bmp_sha256:str
    width:int
    height:int
    bmp:bytes

def validate_image(item):
    require(type(item) is GalleryImage and GROUP.fullmatch(item.group)
            and type(item.photo) is int and 1<=item.photo<=MAX_SCAN_PHOTOS
            and ASSET.fullmatch(item.asset) and HEX.fullmatch(item.source_sha256)
            and HEX.fullmatch(item.bmp_sha256),"Invalid gallery image metadata")
    info=validate_bmp(item.bmp)
    require((info.width,info.height)==(item.width,item.height)
            and 1600<=info.width<=2400 and 900<=info.height<=1500
            and info.width>=1.3*info.height and sha(item.bmp)==item.bmp_sha256,
            "Invalid canonical gallery image or resolution")
    return item
