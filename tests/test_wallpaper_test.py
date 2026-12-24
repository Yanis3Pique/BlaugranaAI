import contextlib
import ctypes
import hashlib
import io
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from src.blaugrana import ml_classifier as c, ml_dataset as d, wallpaper_test as w
from src.blaugrana.security.canonical_bmp import encode_rgb24
from test_ml_classifier import create_batch, vector_matrix


def row(group="local-test-01", photo=1, margin=.8, width=2400, height=1500):
    return {"group":group,"photo":photo,"margin":margin,"width":width,"height":height,
            "tier":"candidate" if margin>=.5 else "borderline" if margin>=.25 else "reject"}


class SelectionTests(unittest.TestCase):
    def test_select_top_eligible(self):
        rows=[row(photo=1,margin=1.1,width=640,height=480),
              row(photo=2,margin=.9),row(photo=3,margin=.8)]
        self.assertEqual(w.select_candidate({"ranked":rows})["photo"],2)

    def test_explicit_photo(self):
        rows=[row(photo=1),row(photo=2)]
        self.assertEqual(w.select_candidate({"ranked":rows},"local-test-01",2)["photo"],2)

    def test_borderline_rejected(self):
        with self.assertRaises(ValueError):
            w.select_candidate({"ranked":[row(margin=.49)]})

    def test_automatic_collector_disallowed(self):
        with self.assertRaises(ValueError):
            w.select_candidate({"ranked":[row(group="fcb-123")]})

    def test_portrait_rejected(self):
        with self.assertRaises(ValueError):
            w.select_candidate({"ranked":[row(width=1600,height=2500)]})

    def test_partial_selection_rejected(self):
        with self.assertRaises(ValueError):
            w.select_candidate({"ranked":[row()]},group="local-test-01")

    def test_apply_requires_explicit_selection(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            w.main(["--run","run-ignored","--preview","preview-ignored","--apply"])

    def test_gates_not_relaxed(self):
        with patch.object(w.policy,"WALLPAPER_ENABLED",True),self.assertRaises(ValueError):
            w.gates()


class CanonicalStoreTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.parent=self.root/"wallpapers"
        self.blob=encode_rgb24(5,3,b"\x01\x02\x03"*15)
        self.digest=hashlib.sha256(self.blob).hexdigest()

    def test_publish_exact_and_repeat(self):
        path=w.save_canonical(self.parent,self.blob,self.digest)
        self.assertEqual(path.read_bytes(),self.blob)
        self.assertEqual(path,w.save_canonical(self.parent,self.blob,self.digest))

    def test_reject_tampered_copy(self):
        path=w.save_canonical(self.parent,self.blob,self.digest)
        path.write_bytes(b"not BMP")
        with self.assertRaises(ValueError):
            w.save_canonical(self.parent,self.blob,self.digest)

    def test_reject_bad_digest(self):
        with self.assertRaises(ValueError):
            w.save_canonical(self.parent,self.blob,"0"*64)

    def test_reject_unknown_store_entry(self):
        self.parent.mkdir()
        (self.parent/"unrelated.txt").write_text("keep")
        with self.assertRaises(ValueError):
            w.save_canonical(self.parent,self.blob,self.digest)
        self.assertEqual((self.parent/"unrelated.txt").read_text(),"keep")

    def test_reject_symlink(self):
        target=self.root/"target"
        target.mkdir()
        try:
            self.parent.symlink_to(target,target_is_directory=True)
        except (OSError,NotImplementedError):
            self.skipTest("symlink not available")
        with self.assertRaises(ValueError):
            w.save_canonical(self.parent,self.blob,self.digest)


class NativeProtocolTests(unittest.TestCase):
    def test_get_wallpaper_reads_buffer(self):
        def fake(action,size,ptr,flags):
            self.assertEqual((action,size,flags),(w.SPI_GETDESKWALLPAPER,260,0))
            value=ctypes.create_unicode_buffer("C:/old.bmp")
            ctypes.memmove(ptr,value,ctypes.sizeof(value))
            return 1
        self.assertEqual(w.get_wallpaper(fake),"C:/old.bmp")

    def test_desktop_apply_only(self):
        path=Path("test.bmp")
        def fake(action,param,ptr,flags):
            self.assertEqual((action,param,flags),(w.SPI_SETDESKWALLPAPER,0,3))
            self.assertEqual(ctypes.cast(ptr,ctypes.c_wchar_p).value,str(path))
            return 1
        w.apply_wallpaper(fake,path)

    def test_reject_non_bmp_path_before_call(self):
        with self.assertRaises(ValueError):
            w.apply_wallpaper(lambda *_: self.fail("unexpected native call"),Path("bad.jpg"))


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.project=Path(tmp.name)
        data=self.project/"data"
        self.dataset=data/"dataset"/"batches"
        self.review=data/"review"
        self.runs=data/"ml_runs"
        self.classifiers=data/"ml_classifiers"
        self.previews=data/"ml_previews"
        for i in range(4):
            create_batch(self.dataset,f"batch-{i}",f"event-{i}",
                         "positive" if i%2 else "negative",i)
        with contextlib.redirect_stdout(io.StringIO()):
            train=d.stage_dataset(self.dataset,self.project/"training")
            run_folder=d.publish(self.runs,train,vector_matrix(4),
                                 struct.pack("<12d",.1,.9,.1,.9,-1.,1.,-1.,1.,.1,.9,.1,.9))
        self.run_id=run_folder.name
        run=c.load_run(self.runs,self.run_id)
        self.classifier_id,_=c.export_classifier(self.classifiers,run,[1.]+[0.]*383,.1)
        _,doc=c.find_classifier(self.classifiers,run)
        self.group="local-test-01"
        self.bmp=encode_rgb24(1600,900,b"\x01\x02\x03"*(1600*900))
        _,self.folder=create_batch(self.review,self.group,self.group,"positive",91,unlabelled=True,bmp=self.bmp)
        self.digest=hashlib.sha256(self.bmp).hexdigest()
        rows=[{"index":0,"group":self.group,"photo":1,"bmp_sha256":self.digest,"width":1600,"height":900}]
        report=c.preview_report(self.classifier_id,doc,rows,vector_matrix(1))
        self.preview_id,_=c.write_new_json(self.previews,"preview",report)

    def test_verify_full_local_preview_and_photo(self):
        item,blob=w.load_selection(self.project,self.run_id,self.preview_id)
        self.assertEqual((item["photo"],item["bmp_sha256"],blob),(1,self.digest,self.bmp))

    def test_refuse_tampered_review(self):
        (self.folder/(self.digest+".bmp")).write_bytes(b"corrupted")
        with self.assertRaises(ValueError):
            w.load_selection(self.project,self.run_id,self.preview_id)


if __name__=="__main__":
    unittest.main()
