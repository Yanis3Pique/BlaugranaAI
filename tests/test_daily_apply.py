from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src.blaugrana import daily_apply as a, daily_preview as d, daily_task as t
from src.blaugrana.ml_classifier import write_new_json
from src.blaugrana.security.canonical_bmp import encode_rgb24
from src.blaugrana.wallpaper_test import save_canonical

RUN="run-"+"a"*20
CID="classifier-"+"b"*20
ROOT="https://www.fcbarcelona.com/en/football/first-team/photos/"
URL1=ROOT+"101/in-photos"
URL2=ROOT+"102/in-photos"


class ApplyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bmp=encode_rgb24(1600,900,b"\x01\x02\x03"*(1600*900))
        cls.bmp2=encode_rgb24(1600,900,b"\x04\x05\x06"*(1600*900))
        cls.bmp3=encode_rgb24(1600,900,b"\x07\x08\x09"*(1600*900))

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.data=Path(self.temp.name)
        self.parent=self.data/"daily_preview"
        self.urls=[URL1]
        self.launches=0
        self.scans=0
        self.desktop="original.jpg"
        self.actions=[]
        self.margin=.7
        self.image=self.bmp

    def launch(self,flag,task):
        self.assertTrue(flag)
        self.assertEqual(task,"index")
        self.launches+=1
        return self.urls

    def scan(self,url):
        self.scans+=1
        gid=d.approved(url).gallery_id
        digest=a.sha(self.image)
        tier="candidate" if self.margin>=.5 else "borderline" if self.margin>=.25 else "reject"
        row={"index":0,"photo":1,"group":"fcb-"+gid,"asset":"12345678-1234-1234-1234-123456789abc",
             "source_sha256":"c"*64,"bmp_sha256":digest,"width":1600,"height":900,
             "margin":self.margin,"tier":tier}
        report={"schema":1,"purpose":"full-gallery-preview; no wallpaper change",
                "gallery_id":gid,"gallery_url":url,"inventory_sha256":"d"*64,
                "slides":1,"portraits":0,"count":1,"training_run":RUN,"classifier_id":CID,
                "candidate_margin":.5,"review_margin":.25,"ranked":[row],
                "selected_index":0 if tier=="candidate" else None}
        if tier=="candidate": save_canonical(self.data/a.AUTO_STORE,self.image,digest)
        art,_=write_new_json(self.data/"gallery_runs","scan",report)
        return art,report

    def read(self):
        return self.desktop

    def apply(self,path):
        self.actions.append(path)
        self.desktop=str(path)

    def daily(self,scan=None,setter=None):
        return a.daily(self.data,RUN,CID,self.launch,scan or self.scan,self.read,setter or self.apply)

    def test_candidate_applied_only_once(self):
        state=self.daily()
        self.assertEqual(len(self.actions),1)
        self.assertEqual(state["completed"][0]["candidate_sha256"],a.sha(self.bmp))
        self.assertFalse((self.parent/d.INTENT_NAME).exists())
        self.daily()
        self.assertEqual(self.scans,1)
        self.assertEqual(len(self.actions),1)

    def test_reject_and_borderline_never_apply(self):
        self.margin=.49
        self.daily()
        self.urls=[URL2,URL1]
        self.margin=-.2
        self.daily()
        self.assertEqual(self.actions,[])
        self.assertEqual(self.desktop,"original.jpg")
        self.assertEqual(self.scans,2)

    def test_exact_threshold_applies(self):
        self.margin=.5
        self.daily()
        self.assertEqual(len(self.actions),1)

    def test_failed_apply_recovered_without_network(self):
        def fail(path): raise OSError("test failure")
        with self.assertRaises(OSError): self.daily(setter=fail)
        self.assertTrue((self.parent/d.INTENT_NAME).exists())
        self.assertEqual(d.load_state(self.parent,RUN,CID)["pending"],[URL1])
        self.daily()
        self.assertEqual(self.scans,1)
        self.assertEqual(self.launches,1)
        self.assertEqual(len(self.actions),1)

    def test_readback_mismatch_stops(self):
        with self.assertRaisesRegex(ValueError,"readback differs"):
            self.daily(setter=lambda path:None)
        self.assertTrue((self.parent/d.INTENT_NAME).exists())
        self.assertEqual(d.load_state(self.parent,RUN,CID)["completed"],[])

    def test_already_applied_after_failure_not_repeated(self):
        def fail_after(path):
            self.apply(path)
            raise OSError("crash after action")
        with self.assertRaises(OSError): self.daily(setter=fail_after)
        self.daily()
        self.assertEqual(len(self.actions),1)
        self.assertEqual(self.launches,1)

    def test_corrupt_candidate_rejected_before_action(self):
        def corrupt(url):
            art,report=self.scan(url)
            (self.data/a.AUTO_STORE/(a.sha(self.bmp)+".bmp")).write_bytes(b"bad")
            return art,report
        with self.assertRaises(ValueError): self.daily(scan=corrupt)
        self.assertEqual(self.actions,[])

    def test_forged_tier_rejected(self):
        def corrupt(url):
            art,r=self.scan(url)
            r["ranked"][0]["margin"]=.1
            return art,r
        with self.assertRaisesRegex(ValueError,"tier"):
            self.daily(scan=corrupt)
        self.assertEqual(self.actions,[])

    def test_retention_three_generations(self):
        self.daily()
        first=self.actions[-1]
        self.urls=[URL2,URL1]; self.image=self.bmp2
        self.daily()
        second=self.actions[-1]
        self.urls=[ROOT+"103/in-photos",URL2,URL1]; self.image=self.bmp3
        self.daily()
        third=self.actions[-1]
        self.assertFalse(first.exists())
        self.assertTrue(second.exists())
        self.assertTrue(third.exists())
        self.assertEqual(len(list((self.data/a.AUTO_STORE).iterdir())),2)

    def test_preview_cannot_bypass_pending_intent(self):
        with self.assertRaises(OSError):
            self.daily(setter=lambda _: (_ for _ in ()).throw(OSError("fail")))
        with self.assertRaisesRegex(ValueError,"Pending wallpaper application"):
            d.daily(self.data,RUN,CID,self.launch,self.scan)
        self.assertEqual(self.launches,1)

    def test_old_preview_not_replayed(self):
        # A Phase 8A completed gallery has null candidate, and remains complete.
        self.margin=-.5
        d.daily(self.data,RUN,CID,self.launch,self.scan)
        self.margin=.9
        self.daily()
        self.assertEqual(self.scans,1)
        self.assertEqual(self.actions,[])

    def test_report_hash_tamper_after_failure_rejected(self):
        with self.assertRaises(OSError):
            self.daily(setter=lambda _: (_ for _ in ()).throw(OSError("fail")))
        entry=a.load_intent(self.parent,RUN,CID)
        (self.data/"gallery_runs"/(entry["scan_id"]+".json")).write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError,"hash mismatch"):
            self.daily()
        self.assertEqual(self.actions,[])

    def test_intent_tamper_rejected_before_network(self):
        with self.assertRaises(OSError):
            self.daily(setter=lambda _: (_ for _ in ()).throw(OSError("fail")))
        (self.parent/d.INTENT_NAME).write_text("{}")
        with self.assertRaisesRegex(ValueError,"hash or format"):
            self.daily()
        self.assertEqual(self.launches,1)
        self.assertEqual(self.actions,[])

    def test_completed_intent_not_reapplied(self):
        state=self.daily()
        a.save_intent(self.parent,state["completed"][0],RUN,CID)
        self.desktop="user-changed.jpg"
        self.daily()
        self.assertEqual(len(self.actions),1)
        self.assertEqual(self.desktop,"user-changed.jpg")
        self.assertEqual(self.launches,1)

    def test_bounded_task_log_and_exit_code(self):
        log=t.BoundedLog()
        log.write("x"*(t.MAX_LOG+100))
        blob=log.result(1)
        self.assertLessEqual(len(blob),t.MAX_LOG)
        self.assertIn(b"LOG TRUNCATED",blob)
        self.assertTrue(blob.endswith(b"Exit code: 1\n"))
        t.save_log(self.data,blob)
        self.assertEqual((self.data/t.LOG_NAME).read_bytes(),blob)


if __name__=="__main__":
    unittest.main()
