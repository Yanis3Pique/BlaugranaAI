import contextlib
import io
from pathlib import Path
import runpy
import tempfile
import time
import unittest
import warnings

from src.blaugrana import gallery_pipeline as p, gallery_checkpoint as c, gallery_slides as g
from src.blaugrana.gallery_input import GalleryImage,sha
from src.blaugrana.security.canonical_bmp import encode_rgb24
from test_gallery_slides import album,slide,URL

class CheckpointTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bmp=encode_rgb24(2400,1500,b"\x01\x02\x03"*(2400*1500))

    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.cache=self.root/"checkpoints"
        self.inv=g.discover_gallery_slides(album(slide(0),slide(1)),"123")
        self.items=[GalleryImage("fcb-123",i+1,x.asset_id,sha(str(i).encode()),
                                  sha(self.bmp),2400,1500,self.bmp)
                    for i,x in enumerate(self.inv.photos)]

    def test_command_entry_class_remains_stable(self):
        # Emulate python -m re-executing the entry module under another name.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore",RuntimeWarning)
            entry=runpy.run_module("src.blaugrana.gallery_pipeline",run_name="__entry_test__")
        self.assertIs(entry["GalleryImage"],GalleryImage)
        obj=entry["GalleryImage"]("fcb-123",1,self.items[0].asset,sha(b"a"),
                                 sha(self.bmp),2400,1500,self.bmp)
        rows=p.stage_gallery_inputs([obj],self.root/"stage")
        self.assertEqual(len(rows),1)

    def test_checkpoint_roundtrip(self):
        path=c.save_checkpoint(self.cache,self.inv,self.items)
        self.assertEqual(c.load_checkpoint(self.cache,self.inv),self.items)
        self.assertEqual((path/"0000.bmp").read_bytes(),self.bmp)
        c.discard_checkpoint(self.cache,self.inv)
        self.assertIsNone(c.load_checkpoint(self.cache,self.inv))

    def test_tampering_rejected(self):
        path=c.save_checkpoint(self.cache,self.inv,self.items)
        with (path/"0001.bmp").open("r+b") as f:
            f.seek(100); f.write(b"BAD")
        with self.assertRaises(ValueError):
            c.load_checkpoint(self.cache,self.inv)

    def test_different_gallery_inventory_not_reused(self):
        c.save_checkpoint(self.cache,self.inv,self.items)
        other=g.discover_gallery_slides(album(slide(0)),"123")
        self.assertIsNone(c.load_checkpoint(self.cache,other))

    def test_resume_only_fetches_inventory(self):
        c.save_checkpoint(self.cache,self.inv,self.items)
        calls=[]
        def launch(flag,task,url,**kwargs):
            calls.append(task)
            self.assertEqual(task,"gallery-inventory")
            return g.inventory_document(self.inv)
        with contextlib.redirect_stdout(io.StringIO()):
            inv,items=p.collect_gallery(URL,launch,lambda *_: self.fail("unexpected decoding"),time.monotonic(),
                                        cache_parent=self.cache)
        self.assertEqual(calls,["gallery-inventory"])
        self.assertEqual(items,self.items)

    def test_checkpoint_written_before_inference(self):
        def launch(flag,task,url,**kwargs):
            if task=="gallery-inventory":
                return g.inventory_document(self.inv)
            return [(x.asset_id+".jpg",x.asset_id.encode()) for x in self.inv.photos]
        def sanitize(inputs,batch):
            for source in inputs: batch.add(source,self.bmp)
        with contextlib.redirect_stdout(io.StringIO()):
            inv,items=p.collect_gallery(URL,launch,sanitize,time.monotonic(),cache_parent=self.cache)
        self.assertEqual(c.load_checkpoint(self.cache,inv),items)

    def test_no_incomplete_checkpoint(self):
        def launch(flag,task,url,**kwargs):
            if task=="gallery-inventory":
                return g.inventory_document(self.inv)
            return []
        with contextlib.redirect_stdout(io.StringIO()),self.assertRaises(ValueError):
            p.collect_gallery(URL,launch,lambda *_: self.fail("unexpected decode"),time.monotonic(),
                              cache_parent=self.cache)
        self.assertFalse(self.cache.exists())

if __name__=="__main__":
    unittest.main()
