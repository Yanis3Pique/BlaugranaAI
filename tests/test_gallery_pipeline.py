from dataclasses import replace
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from src.blaugrana import gallery_pipeline as p, gallery_slides as g
from src.blaugrana.security.canonical_bmp import encode_rgb24
from test_gallery_slides import album, slide, URL


class PipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bmp=encode_rgb24(2400,1500,b"\x01\x02\x03"*(2400*1500))

    def setUp(self):
        self.inv=g.discover_gallery_slides(album(*(slide(i) for i in range(5))),"123")
        self.calls=[]
        self.start=time.monotonic()

    def launch(self,flag,task,url,**kwargs):
        self.calls.append((task,kwargs))
        self.assertTrue(flag)
        self.assertEqual(url,URL)
        if task=="gallery-inventory":
            return g.inventory_document(self.inv)
        self.assertEqual(kwargs["inventory"],g.inventory_document(self.inv))
        page=g.inventory_page(self.inv,kwargs["offset"])
        return [(x.asset_id+".jpg",("source-"+x.asset_id).encode()) for x in page]

    def sanitize(self,inputs,batch):
        for source in inputs:
            batch.add(source,self.bmp)

    def inputs(self):
        inv,items=p.collect_gallery(URL,self.launch,self.sanitize,self.start)
        self.assertEqual(inv,self.inv)
        return inv,items

    def scores(self,items,margins):
        rows=[]
        for i,(item,m) in enumerate(zip(items,margins)):
            rows.append({"index":i,"photo":i+1,"group":item.group,"bmp_sha256":item.bmp_sha256,
                         "width":item.width,"height":item.height,"margin":m,
                         "tier":"candidate" if m>=.5 else "borderline" if m>=.25 else "reject"})
        return {"training_run":"run-fixed","classifier_id":"classifier-fixed","count":len(items),
                "candidate_margin":.5,"review_margin":.25,"ranked":rows}

    def report(self,inv,items,margins):
        return p.assemble_report(inv,items,self.scores(items,margins),"run-fixed","classifier-fixed",URL)

    def test_scan_all_pages_in_order(self):
        inv,items=self.inputs()
        self.assertEqual(len(items),5)
        self.assertEqual([x.photo for x in items],list(range(1,6)))
        self.assertEqual([x.asset for x in items],[x.asset_id for x in inv.photos])
        self.assertEqual([task for task,_ in self.calls],["gallery-inventory","gallery-page","gallery-page"])
        self.assertEqual([kwargs["offset"] for _,kwargs in self.calls[1:]],[0,4])

    def test_no_partial_success_on_short_page(self):
        def launch(flag,task,url,**kwargs):
            result=self.launch(flag,task,url,**kwargs)
            return result[:-1] if task=="gallery-page" else result
        with self.assertRaisesRegex(ValueError,"Incomplete"):
            p.collect_gallery(URL,launch,self.sanitize,self.start)

    def test_oversized_inventory_refused_before_images(self):
        self.inv=g.discover_gallery_slides(album(*(slide(i) for i in range(49))),"123")
        with self.assertRaisesRegex(ValueError,"full-scan limit"):
            self.inputs()
        self.assertEqual([task for task,_ in self.calls],["gallery-inventory"])

    def test_mismatch_refused_after_sanitizer(self):
        def sanitize(inputs,batch):
            self.sanitize(inputs,batch)
            batch.records[0]["width"]=624
        with self.assertRaisesRegex(ValueError,"dimension mismatch"):
            p.collect_gallery(URL,self.launch,sanitize,self.start)

    def test_stage_and_full_ranking(self):
        inv,items=self.inputs()
        with tempfile.TemporaryDirectory() as t:
            dest=Path(t)/"images"
            rows=p.stage_gallery_inputs(items,dest)
            self.assertEqual(len(rows),5)
            self.assertEqual((dest/"0004.bmp").read_bytes(),self.bmp)
        report=self.report(inv,items,[.2,.9,.51,.1,.9])
        self.assertEqual(report["count"],5)
        self.assertEqual(report["selected_index"],1)
        self.assertEqual([r["photo"] for r in report["ranked"]],[2,5,3,1,4])

    def test_no_candidate_no_selection(self):
        inv,items=self.inputs()
        report=self.report(inv,items,[.49,.4,.25,.1,-.8])
        self.assertIsNone(report["selected_index"])

    def test_score_tamper_refused(self):
        inv,items=self.inputs()
        score=self.scores(items,[.9]*5)
        score["ranked"][1]["bmp_sha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"image mismatch"):
            p.assemble_report(inv,items,score,"run-fixed","classifier-fixed",URL)

    def test_wrong_inventory_asset_refused(self):
        inv,items=self.inputs()
        items[0]=replace(items[0],asset=items[1].asset)
        with self.assertRaisesRegex(ValueError,"inventory mismatch"):
            self.report(inv,items,[.9]*5)

    def test_incomplete_numeric_scores_refused(self):
        inv,items=self.inputs()
        with self.assertRaisesRegex(ValueError,"Incomplete gallery inference"):
            self.report(inv,items,[.9]*4)

    def test_reject_tampered_bmp_before_staging(self):
        _,items=self.inputs()
        items[0]=replace(items[0],bmp=b"bad")
        with tempfile.TemporaryDirectory() as t, self.assertRaises(ValueError):
            p.stage_gallery_inputs(items,Path(t)/"images")

    def test_scan_deadline_prevents_network(self):
        with patch.object(p,"MAX_SCAN_SECONDS",-1), self.assertRaises(ValueError):
            self.inputs()
        self.assertEqual(self.calls,[])


if __name__=="__main__":
    unittest.main()
