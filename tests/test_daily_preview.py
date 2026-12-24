from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src.blaugrana import daily_preview as d, gallery_pipeline as p, gallery_slides as gs
from src.blaugrana.ml_classifier import write_new_json
from src.blaugrana.security import policy
from src.blaugrana.security.canonical_bmp import encode_rgb24

RUN = "run-" + "a"*20
CLASSIFIER = "classifier-" + "b"*20
ROOT = "https://www.fcbarcelona.com/en/football/first-team/photos/"
URL1, URL2, URL3 = (ROOT + str(i) + "/in-photos" for i in (101, 102, 103))


class DailyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.data = Path(self.temp.name)
        self.parent = self.data / "daily_preview"
        self.urls = [URL2, URL1]
        self.calls = []
        self.launches = []

    def launch(self, online, task):
        self.assertTrue(online)
        self.assertEqual(task, "index")
        self.launches.append(task)
        return self.urls

    def scan(self, url):
        self.calls.append(url)
        g = d.approved(url)
        report = {"schema": 1, "purpose": "full-gallery-preview; no wallpaper change",
                  "gallery_id": g.gallery_id, "gallery_url": url,
                  "training_run": RUN, "classifier_id": CLASSIFIER, "candidate_margin": .5,
                  "review_margin": .25, "ranked": [], "count": 0, "selected_index": None}
        artifact, _ = write_new_json(self.data / "gallery_runs", "scan", report)
        return artifact, report

    def daily(self, scan=None):
        return d.daily(self.data, RUN, CLASSIFIER, self.launch, scan or self.scan)

    def test_initial_baseline_and_repeat_no_scan(self):
        first = self.daily()
        self.assertEqual(first["baseline"], ["101"])
        self.assertEqual(first["pending"], [])
        self.assertEqual(first["completed"][0]["url"], URL2)
        second = self.daily()
        self.assertEqual(first, second)
        self.assertEqual(self.calls, [URL2])
        self.assertEqual(self.launches, ["index", "index"])
        self.assertFalse((self.parent / d.LOCK_NAME).exists())

    def test_new_ids_scanned_without_reprocessing_old(self):
        self.daily()
        self.urls = [URL3, URL2, URL1]
        state = self.daily()
        self.assertEqual(self.calls, [URL2, URL3])
        self.assertEqual([x["url"] for x in state["completed"]], [URL2, URL3])

    def test_failed_scan_remains_pending_and_retries(self):
        def fail(url):
            raise RuntimeError("inference failed")
        with self.assertRaisesRegex(RuntimeError, "inference failed"):
            self.daily(fail)
        state = d.load_state(self.parent, RUN, CLASSIFIER)
        self.assertEqual(state["pending"], [URL2])
        self.assertEqual(state["completed"], [])
        self.assertFalse((self.parent / d.LOCK_NAME).exists())
        self.daily()
        self.assertEqual(self.calls, [URL2])

    def test_one_gallery_per_run_and_queue_persists(self):
        self.daily()
        extra = ROOT + "104/training"
        self.urls = [extra, URL3, URL2, URL1]
        state = self.daily()
        self.assertEqual(state["pending"], [URL3])
        self.assertEqual(self.calls, [URL2, extra])
        self.urls = [extra, URL2, URL1]  # queued URL falls off current index
        state = self.daily()
        self.assertEqual(state["pending"], [])
        self.assertEqual(self.calls, [URL2, extra, URL3])

    def test_verified_capacity_deferral_not_completed(self):
        def over_limit(url):
            raise p.GalleryCapacityError("verified count exceeds cap")
        result = self.daily(over_limit)
        self.assertEqual(result["completed"], [])
        self.assertEqual(result["pending"], [])
        self.assertEqual(result["deferred"], [{"url":URL2, "reason":"verified-inventory-capacity"}])
        self.urls = [URL3, URL2, URL1]
        result = self.daily()
        self.assertEqual(self.calls, [URL3])
        self.assertEqual(result["completed"][0]["url"], URL3)

    def test_invalid_index_no_state_or_scan(self):
        self.urls = [URL2, "https://evil.example/"]
        with self.assertRaises(ValueError):
            self.daily()
        self.assertFalse((self.parent / d.STATE_NAME).exists())
        self.assertEqual(self.calls, [])

    def test_duplicate_gallery_id_rejected(self):
        self.urls = [URL2, ROOT + "102/other-slug"]
        with self.assertRaisesRegex(ValueError, "Repeated/conflicting"):
            self.daily()

    def test_state_tamper_fails_before_network(self):
        self.daily()
        (self.parent / d.STATE_NAME).write_text("{}")
        with self.assertRaises(ValueError):
            self.daily()
        self.assertEqual(self.launches, ["index"])
        self.assertEqual(self.calls, [URL2])

    def test_model_change_refuses_state(self):
        self.daily()
        with self.assertRaisesRegex(ValueError, "frozen classifier mismatch"):
            d.daily(self.data, RUN, "classifier-"+"c"*20, self.launch, self.scan)
        self.assertEqual(self.launches, ["index"])

    def test_lock_prevents_second_invocation(self):
        self.parent.mkdir()
        with d.exclusive_run(self.parent):
            with self.assertRaisesRegex(RuntimeError, "locked"):
                self.daily()
        self.assertEqual(self.launches, [])

    def test_report_conflict_does_not_mark_completed(self):
        def wrong(url):
            artifact, report = self.scan(url)
            report["gallery_id"] = "999"
            return artifact, report
        with self.assertRaisesRegex(ValueError, "provenance"):
            self.daily(wrong)
        self.assertEqual(d.load_state(self.parent, RUN, CLASSIFIER)["pending"], [URL2])

    def test_gates_unchanged(self):
        with patch.object(policy, "WALLPAPER_ENABLED", True):
            with self.assertRaisesRegex(ValueError, "gates"):
                self.daily()
        self.assertEqual(self.launches, [])

    def test_history_bound(self):
        baseline = [str(n) for n in range(1, d.MAX_TRACKED + 1)]
        state = {"schema": 1, "training_run": RUN, "classifier_id": CLASSIFIER,
                 "baseline": baseline, "pending": [], "completed": [], "deferred": []}
        with self.assertRaisesRegex(ValueError, "history"):
            d.discover_pending(state, [ROOT + "5000/in-photos"], RUN, CLASSIFIER)

    def test_empty_gallery_records_complete_report_without_ml(self):
        inv = gs.Inventory("102", 1, 1, ())
        def launch(flag, task, url, **kwargs):
            self.assertEqual(task, "gallery-inventory")
            return gs.inventory_document(inv)
        def not_called(*args, **kwargs):
            self.fail("No decoder/ML should run on an empty landscape inventory")
        state = self.daily(lambda url: p.scan_gallery(self.data, url, RUN, CLASSIFIER,
                                                      launch, not_called, not_called))
        row = state["completed"][0]
        self.assertIsNone(row["candidate_sha256"])
        report = d.json_bytes((self.data / "gallery_runs" / (row["scan_id"] + ".json")).read_bytes())
        self.assertEqual(report["count"], 0)
        self.assertFalse((self.data / "gallery_checkpoints").exists())

    def test_candidate_saved_and_verified_but_not_applied(self):
        from test_gallery_slides import album, slide
        inv = gs.discover_gallery_slides(album(slide(0)),"123")
        # Use the known synthetic gallery ID and a real canonical BMP.
        url = ROOT + "123/in-photos"
        self.urls = [url]
        bmp = encode_rgb24(2400,1500,b"\x01\x02\x03"*(2400*1500))
        def launch(flag, task, endpoint, **kwargs):
            self.assertEqual(endpoint, url)
            if task == "gallery-inventory":
                return gs.inventory_document(inv)
            return [(inv.photos[0].asset_id+".jpg", b"fixture")]
        def sanitize(inputs,batch):
            for source in inputs: batch.add(source,bmp)
        def score(mode,run_id,*,gallery_images):
            self.assertEqual(mode, "gallery-preview")
            self.assertEqual(run_id,RUN)
            rows = [{"index":0,"photo":1,"group":gallery_images[0].group,
                     "bmp_sha256":gallery_images[0].bmp_sha256,"width":2400,"height":1500,
                     "margin":.9,"tier":"candidate"}]
            return {"training_run":RUN,"classifier_id":CLASSIFIER,"count":1,
                    "candidate_margin":.5,"review_margin":.25,"ranked":rows}
        state = self.daily(lambda u: p.scan_gallery(self.data,u,RUN,CLASSIFIER,launch,sanitize,score))
        entry = state["completed"][0]
        self.assertEqual(entry["candidate_sha256"],d.sha(bmp))
        self.assertEqual((self.data / "gallery_candidates" / (d.sha(bmp)+".bmp")).read_bytes(),bmp)
        self.assertFalse((self.data / "wallpapers").exists())
        self.assertEqual(list((self.data / "gallery_checkpoints").iterdir()),[])


if __name__ == "__main__":
    unittest.main()
