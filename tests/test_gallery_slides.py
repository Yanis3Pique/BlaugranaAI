import hashlib
import html as esc
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src.blaugrana import gallery_slides as g
from src.blaugrana.gallery_probe import probe
from src.blaugrana.security import collector_worker as c
from src.blaugrana.security.canonical_bmp import encode_rgb24

BASE="https://www.fcbarcelona.com/photo-resources/2026/11/03/"
URL="https://www.fcbarcelona.com/en/football/first-team/photos/123/match-photos"

def asset(i):
    return BASE+f"00000000-0000-0000-0000-{i+1:012d}/photo.jpg"

def data(i):
    src=asset(i)
    return {"srcset":[{"src":src+"?width=1200&height=750, "+src+"?width=2400&height=1500 2x",
                       "media":""}],"img":src+"?width=1200&height=750"}

def slide(i,portrait=False,full=None,download=None):
    if full is None:
        full=json.dumps(data(i))
    if download is None:
        download=asset(i)+"?width=3200&height=2000"
    return (f'<a class="gallery-landing-listing__item ratio-16-10 js-gallery-expand" '
            f'data-index="{i}" data-portrait="{str(portrait).lower()}" '
            f'data-download="{esc.escape(download,quote=True)}" '
            f'data-fullscreen-data="{esc.escape(full,quote=True)}"><img src="irrelevant"></a>')

def album(*items,id="123"):
    return ('<div><div class="gallery-landing-listing" data-widget="gallery-album" '
            f'data-playlist="{id}">'+''.join(items)+'</div></div>').encode()

class ParserTests(unittest.TestCase):
    def test_select_fullscreen_not_badge_or_download(self):
        blob=b'<img src="'+asset(10).encode()+b'?width=112&height=112">'+album(slide(0),slide(1,True),slide(2))
        inv=g.discover_gallery_slides(blob,"123")
        self.assertEqual((inv.slides,inv.portraits,len(inv.photos)),(3,1,2))
        self.assertEqual([(p.width,p.height) for p in inv.photos],[(2400,1500)]*2)
        self.assertEqual(inv.photos[1].url,asset(2)+"?width=2400&height=1500")

    def test_wrong_playlist(self):
        with self.assertRaises(ValueError):
            g.discover_gallery_slides(album(slide(0),id="999"),"123")

    def test_unscoped_anchor_ignored(self):
        with self.assertRaises(ValueError):
            g.discover_gallery_slides(slide(0).encode(),"123")

    def test_ignore_inert_template_and_svg(self):
        inv=g.discover_gallery_slides(album("<template>"+slide(0)+"</template>",
                                            '<svg><use/></svg>',slide(0)),"123")
        self.assertEqual(inv.slides,1)

    def test_missing_index(self):
        with self.assertRaises(ValueError):
            g.discover_gallery_slides(album(slide(0),slide(2)),"123")

    def test_duplicate_album(self):
        with self.assertRaises(ValueError):
            g.discover_gallery_slides(album(slide(0))+album(slide(0)),"123")

    def test_external_url_rejected(self):
        corrupted=json.dumps(data(0)).replace("www.fcbarcelona.com","evil.example")
        with self.assertRaises(ValueError):
            g.discover_gallery_slides(album(slide(0,full=corrupted)),"123")

    def test_different_asset_rejected(self):
        with self.assertRaises(ValueError):
            g.discover_gallery_slides(album(slide(0,full=json.dumps(data(1)))),"123")

    def test_duplicate_json_key_rejected(self):
        with self.assertRaises(ValueError):
            g.discover_gallery_slides(album(slide(0,full='{"img":"","img":"","srcset":[]}')),"123")

    def test_no_desktop_variant_rejected(self):
        full=json.dumps(data(0)).replace("2400","1200").replace("1500","750")
        with self.assertRaises(ValueError):
            g.discover_gallery_slides(album(slide(0,full=full)),"123")

    def test_landscape_only_document_and_pages(self):
        inv=g.discover_gallery_slides(album(*(slide(i) for i in range(9))),"123")
        doc=g.inventory_document(inv)
        self.assertEqual(g.validate_inventory_document(doc,"123"),inv)
        self.assertEqual([len(g.inventory_page(inv,i)) for i in (0,4,8)],[4,4,1])
        self.assertEqual(len({p.asset_id for i in (0,4,8) for p in g.inventory_page(inv,i)}),9)

    def test_reject_modified_inventory(self):
        inv=g.discover_gallery_slides(album(slide(0),slide(1)),"123")
        doc=g.inventory_document(inv)
        doc["urls"].reverse()
        with self.assertRaises(ValueError):
            g.validate_inventory_document(doc,"123")

    def test_bad_offset(self):
        inv=g.discover_gallery_slides(album(slide(0)),"123")
        for i in (-4,1,4,True):
            with self.assertRaises(ValueError):
                g.inventory_page(inv,i)


class WorkerTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        (self.root/"writable").mkdir()
        self.html=album(*(slide(i) for i in range(6)))
        self.inv=g.discover_gallery_slides(self.html,"123")

    def test_inventory_requests_only_html(self):
        with patch.object(c,"fetch",return_value=(self.html,"text/html")) as fetch:
            self.assertEqual(c.run(self.root,"gallery-inventory",URL),71)
        self.assertEqual(fetch.call_count,1)
        self.assertEqual(json.loads((self.root/"writable"/"result.txt").read_bytes()),
                         g.inventory_document(self.inv))

    def test_page_requests_only_frozen_slice(self):
        def fake(url,budget,image=False):
            return (b"\xff\xd8\xffx","image/jpeg") if image else (self.html,"text/html")
        with patch.object(c,"fetch",side_effect=fake) as fetch,patch.object(c.time,"sleep"):
            self.assertEqual(c.run(self.root,"gallery-page",URL,"4",self.inv.digest),71)
        self.assertEqual([call.args[0] for call in fetch.call_args_list],
                         [URL]+[p.url for p in self.inv.photos[4:]])
        self.assertTrue(all(call.kwargs.get("image") for call in fetch.call_args_list[1:]))

    def test_inventory_change_prevents_image_download(self):
        with patch.object(c,"fetch",return_value=(self.html,"text/html")) as fetch:
            with self.assertRaises(ValueError):
                c.run(self.root,"gallery-page",URL,"0","0"*64)
        self.assertEqual(fetch.call_count,1)

    def test_normal_gallery_uses_fullscreen(self):
        def fake(url,budget,image=False):
            return (b"\xff\xd8\xffx","image/jpeg") if image else (self.html,"text/html")
        with patch.object(c,"fetch",side_effect=fake) as fetch,patch.object(c.time,"sleep"):
            self.assertEqual(c.run(self.root,"gallery",URL),71)
        self.assertEqual([call.args[0] for call in fetch.call_args_list[1:]], [p.url for p in self.inv.photos])


class ProbeTests(unittest.TestCase):
    def test_probe_inventory_and_one_page_only(self):
        inv=g.discover_gallery_slides(album(*(slide(i) for i in range(6))),"123")
        calls=[]
        def launch(flag,task,url,**kwargs):
            calls.append((task,kwargs))
            self.assertTrue(flag)
            self.assertEqual(url,URL)
            if task=="gallery-inventory":
                return g.inventory_document(inv)
            self.assertEqual(kwargs,{"offset":0,"inventory":g.inventory_document(inv)})
            return [(p.asset_id+".jpg",b"fixture-"+str(i).encode()) for i,p in enumerate(inv.photos[:4])]
        def sanitize(inputs,batch):
            self.assertEqual(len(inputs),4)
            self.assertEqual(len(set(x.digest for x in inputs)),4)
            for x in inputs:
                batch.records.append({"width":2400,"height":1500})
        self.assertEqual(len(probe(URL,launch,sanitize)),4)
        self.assertEqual([x[0] for x in calls],["gallery-inventory","gallery-page"])

    def test_probe_rejects_mismatched_decoded_dimensions(self):
        inv=g.discover_gallery_slides(album(slide(0)),"123")
        def launch(flag,task,url,**kwargs):
            if task=="gallery-inventory":
                return g.inventory_document(inv)
            return [(inv.photos[0].asset_id+".jpg",b"fixture")]
        def sanitize(inputs,batch):
            batch.records.append({"width":624,"height":368})
        with self.assertRaises(ValueError):
            probe(URL,launch,sanitize)


if __name__=="__main__":
    unittest.main()
