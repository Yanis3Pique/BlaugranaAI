"""Strict, offline extractor for the observed gallery-album HTML structure.
Do not execute website code. Only observed, first-party, validated URLs.
"""
from dataclasses import dataclass
import hashlib
from html.parser import HTMLParser
import json
import re

from .photo_discovery import (PhotoCandidate, validate_photo_url, PhotoDiscoveryError,
                              MAX_TAGS, MAX_PHOTOS, MAX_ATTR)
from .security.policy import LIMITS

GALLERY_ID = re.compile(r"[1-9][0-9]{0,14}")
INDEX = re.compile(r"0|[1-9][0-9]{0,2}")
DESCRIPTOR = re.compile(r"(?:[1-9][0-9]{0,3}w|[1-9](?:\.[0-9]{1,2})?x)")
IGNORED = frozenset({"script", "style", "template", "noscript", "textarea",
                     "title", "xmp", "iframe", "noembed", "noframes",
                     "plaintext", "svg", "math"})


def check(condition, message):
    if not condition:
        raise PhotoDiscoveryError(message)


def unique_pairs(items):
    result = {}
    for key, value in items:
        check(key not in result, "Duplicate fullscreen JSON key")
        result[key] = value
    return result


@dataclass(frozen=True, slots=True)
class Inventory:
    gallery_id: str
    slides: int
    portraits: int
    photos: tuple[PhotoCandidate, ...]

    @property
    def digest(self):
        # Bind complete ordered URL list to the numeric gallery ID.
        payload = json.dumps([self.gallery_id, self.slides, self.portraits,
                              [p.url for p in self.photos]],
                             ensure_ascii=True,separators=(",",":")).encode("ascii")
        return hashlib.sha256(payload).hexdigest()


def desktop_variant(download, raw):
    check(type(raw) is str and 0 < len(raw) <= MAX_ATTR,
          "Missing or excessive fullscreen data")
    try:
        data = json.loads(raw, object_pairs_hook=unique_pairs)
    except (ValueError, RecursionError) as exc:
        raise PhotoDiscoveryError("Invalid fullscreen JSON") from exc
    check(type(data) is dict and set(data) == {"srcset","img"}
          and type(data["img"]) is str and type(data["srcset"]) is list
          and 1 <= len(data["srcset"]) <= 8, "Unexpected fullscreen schema")
    urls = [data["img"]]
    for entry in data["srcset"]:
        check(type(entry) is dict and set(entry) == {"src","media"}
              and type(entry["src"]) is str and type(entry["media"]) is str
              and len(entry["src"])<=MAX_ATTR and len(entry["media"])<=128,
              "Invalid fullscreen srcset entry")
        entries = entry["src"].split(",")
        check(1 <= len(entries) <= 8, "Invalid fullscreen srcset length")
        for value in entries:
            check(value.isascii() and all(ord(ch)>=32 or ch in "\t\r\n" for ch in value),
                  "Invalid fullscreen srcset character")
            fields = value.split()
            check(1<=len(fields)<=2 and (len(fields)==1 or DESCRIPTOR.fullmatch(fields[1])),
                  "Invalid fullscreen image descriptor")
            urls.append(fields[0])
    base = download.url.split("?",1)[0]
    candidates=[]
    for url in urls:
        photo = validate_photo_url(url)
        check(photo.asset_id == download.asset_id and photo.url.split("?",1)[0] == base,
              "Fullscreen and download asset mismatch")
        if (photo.width is not None and photo.height is not None
            and 1600 <= photo.width <= 2400 and 900 <= photo.height <= 1500
            and photo.width >= 1.3 * photo.height):
            candidates.append(photo)
    check(bool(candidates), "Landscape slide lacks a supported desktop fullscreen variant")
    return max(candidates, key=lambda p:p.width*p.height)


class _AlbumParser(HTMLParser):
    def __init__(self, gallery_id):
        super().__init__(convert_charrefs=True)
        self.gallery_id=gallery_id
        self.tags=0
        self.ignored=[]
        self.div_depth=0
        self.album_depth=None
        self.albums=0
        self.finished=False
        self.assets=set()
        self.slides=0
        self.portraits=0
        self.photos=[]

    def _count(self):
        self.tags+=1
        check(self.tags<=MAX_TAGS,"HTML tag budget exceeded")

    def handle_starttag(self,tag,attrs):
        self._count()
        if tag in IGNORED:
            self.ignored.append(tag)
            return
        if self.ignored:
            return
        a=dict(attrs)
        classes=(a.get("class") or "").split()
        if tag=="div":
            self.div_depth+=1
            if a.get("data-widget")=="gallery-album" or "gallery-landing-listing" in classes:
                check(len(a)==len(attrs) and a.get("data-widget")=="gallery-album"
                      and "gallery-landing-listing" in classes and a.get("data-playlist")==self.gallery_id,
                      "Unexpected album widget or playlist ID")
                check(self.albums==0 and self.album_depth is None,"Repeated album widget")
                self.albums+=1
                self.album_depth=self.div_depth
        if self.album_depth is None or tag!="a":
            return
        if ("gallery-landing-listing__item" not in classes
            and "js-gallery-expand" not in classes and "data-download" not in a):
            return
        check(len(a)==len(attrs) and "gallery-landing-listing__item" in classes
              and "js-gallery-expand" in classes,"Ambiguous gallery slide markup")
        idx=a.get("data-index")
        check(type(idx) is str and INDEX.fullmatch(idx) and int(idx)==self.slides,
              "Missing, duplicate or out-of-order gallery index")
        check(self.slides<MAX_PHOTOS,"Gallery slide budget exceeded")
        portrait=a.get("data-portrait")
        check(portrait in ("true","false"),"Missing orientation flag")
        download=validate_photo_url(a.get("data-download"))
        check(download.asset_id not in self.assets,"Duplicate gallery asset")
        self.assets.add(download.asset_id)
        self.slides+=1
        if portrait=="true":
            self.portraits+=1
            return
        self.photos.append(desktop_variant(download,a.get("data-fullscreen-data")))

    def handle_endtag(self,tag):
        self._count()
        if self.ignored:
            if tag==self.ignored[-1] and tag!="plaintext":
                self.ignored.pop()
            return
        if tag=="div":
            if self.album_depth is not None and self.div_depth==self.album_depth:
                self.album_depth=None
                self.finished=True
            self.div_depth=max(0,self.div_depth-1)

    def handle_startendtag(self,tag,attrs):
        # Foreign self-closing nodes may legitimately occur. Raw-text/inert
        # HTML elements stay ignored until an explicit closing tag.
        if tag=="div":
            raise PhotoDiscoveryError("Self-closing div is ambiguous")
        self.handle_starttag(tag,attrs)
        if tag in ("svg","math"):
            self.handle_endtag(tag)


def discover_gallery_slides(html, gallery_id):
    check(type(gallery_id) is str and GALLERY_ID.fullmatch(gallery_id),"Invalid gallery ID")
    check(type(html) is bytes and 0<len(html)<=LIMITS.max_html_bytes,
          "Invalid or oversized gallery HTML")
    try:
        text=html.decode("utf-8-sig",errors="strict")
    except UnicodeError as exc:
        raise PhotoDiscoveryError("Only UTF-8 gallery HTML is supported") from exc
    check("\0" not in text,"NUL in gallery HTML")
    parser=_AlbumParser(gallery_id)
    try:
        parser.feed(text)
        parser.close()
    except (ValueError,AssertionError) as exc:
        if isinstance(exc,PhotoDiscoveryError):
            raise
        raise PhotoDiscoveryError("Gallery parser rejected input") from exc
    check(parser.albums==1 and parser.finished and parser.slides>0,
          "No complete supported gallery album")
    check(len(parser.photos)+parser.portraits==parser.slides,"Gallery inventory mismatch")
    return Inventory(gallery_id,parser.slides,parser.portraits,tuple(parser.photos))

PAGE_SIZE=4


def inventory_document(inventory):
    return {"gallery_id":inventory.gallery_id,"slides":inventory.slides,
            "portraits":inventory.portraits,"urls":[p.url for p in inventory.photos],
            "digest":inventory.digest}


def validate_inventory_document(doc,gallery_id):
    check(type(doc) is dict and set(doc)=={"gallery_id","slides","portraits","urls","digest"}
          and doc["gallery_id"]==gallery_id and GALLERY_ID.fullmatch(gallery_id),
          "Unexpected inventory metadata")
    slides,portraits,urls=doc["slides"],doc["portraits"],doc["urls"]
    check(type(slides) is int and type(portraits) is int and 1<=slides<=MAX_PHOTOS
          and 0<=portraits<=slides and type(urls) is list and len(urls)==slides-portraits,
          "Invalid inventory counts")
    photos=[]
    seen=set()
    for url in urls:
        photo=validate_photo_url(url)
        check(photo.asset_id not in seen and photo.width is not None and photo.height is not None
              and 1600<=photo.width<=2400 and 900<=photo.height<=1500
              and photo.width>=1.3*photo.height,"Invalid desktop inventory URL")
        seen.add(photo.asset_id)
        photos.append(photo)
    inv=Inventory(gallery_id,slides,portraits,tuple(photos))
    check(doc["digest"]==inv.digest,"Inventory digest mismatch")
    return inv


def inventory_page(inv,offset):
    check(type(offset) is int and 0<=offset<len(inv.photos) and offset%PAGE_SIZE==0,
          "Invalid gallery page offset")
    return inv.photos[offset:offset+PAGE_SIZE]
