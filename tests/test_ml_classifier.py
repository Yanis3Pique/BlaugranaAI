import contextlib
import hashlib
import io
import json
import random
import struct
import tempfile
import unittest
from pathlib import Path

from src.blaugrana import ml_classifier as c, ml_dataset as d
from src.blaugrana.dataset import Batch, InputPhoto
from src.blaugrana.security.canonical_bmp import encode_rgb24


def vector_matrix(count):
    values=[]
    for i in range(count):
        row=[0.0]*384
        row[i]=1.0
        values.extend(row)
    return struct.pack(f"<{count*384}f",*values)


def create_batch(parent,batch_id,group,label,seed,*,unlabelled=False,bmp=None):
    raw=f"fixture-{seed}-{batch_id}".encode()
    photo=InputPhoto(f"photo-{seed}.jpg",hashlib.sha256(raw).hexdigest(),raw)
    rng=random.Random(seed)
    blob=bmp if bmp is not None else encode_rgb24(90,90,bytes(rng.randrange(256) for _ in range(90*90*3)))
    batch=Batch(label,group,batch_id)
    batch.add(photo,blob)
    if unlabelled:
        batch.label="unlabelled"
        batch.records[0]["label"]="unlabelled"
    path=batch.publish(parent)
    return blob,path


class RunTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.dataset=self.root/"dataset"
        self.runs=self.root/"runs"
        self.classifiers=self.root/"classifiers"
        self.reviews=self.root/"reviews"
        self.previews=self.root/"previews"
        self.reviews.mkdir()
        self.blobs=[]
        for i in range(4):
            label="positive" if i%2 else "negative"
            blob,_=create_batch(self.dataset,f"batch-{i}",f"fcb-{100+i}",label,i)
            self.blobs.append(blob)
        with contextlib.redirect_stdout(io.StringIO()):
            rows=d.stage_dataset(self.dataset,self.root/"images")
            score=struct.pack("<12d",.1,.9,.1,.9,-1.,1.,-1.,1.,.1,.9,.1,.9)
            folder=d.publish(self.runs,rows,vector_matrix(4),score)
        self.run_id=folder.name
        self.run=c.load_run(self.runs,self.run_id)
        self.coef=[1.,-1.]+[0.0]*382
        self.intercept=.1

    def test_load_and_verify(self):
        self.assertEqual(len(self.run.rows),4)
        self.assertEqual(len(c.verify_training_dataset(self.dataset,self.run,exact=True)["images"]),4)

    def test_changed_run_hash(self):
        path=self.runs/self.run_id/"features.f32"
        path.write_bytes(bytes(len(path.read_bytes())))
        with self.assertRaisesRegex(ValueError,"hash mismatch"):
            c.load_run(self.runs,self.run_id)

    def test_wrong_run_id(self):
        with self.assertRaises(ValueError):
            c.load_run(self.runs,"../wrong")

    def test_fit_requires_current_dataset(self):
        create_batch(self.dataset,"new-batch","fcb-567","positive",51)
        with self.assertRaisesRegex(ValueError,"Dataset changed"):
            c.verify_training_dataset(self.dataset,self.run,exact=True)
        self.assertEqual(len(c.verify_training_dataset(self.dataset,self.run,exact=False)["images"]),5)

    def test_export_and_find(self):
        artifact,path=c.export_classifier(self.classifiers,self.run,self.coef,self.intercept)
        got,document=c.find_classifier(self.classifiers,self.run)
        self.assertEqual(got,artifact)
        self.assertEqual(document["coef"],self.coef)
        self.assertEqual(document["candidate_margin"],.5)
        self.assertEqual(c.export_classifier(self.classifiers,self.run,self.coef,self.intercept),(artifact,path))

    def test_tampered_classifier(self):
        _,path=c.export_classifier(self.classifiers,self.run,self.coef,self.intercept)
        document=json.loads(path.read_bytes())
        document["coef"][0]=99.
        path.write_bytes(c.canonical_json(document))
        with self.assertRaisesRegex(ValueError,"hash"):
            c.find_classifier(self.classifiers,self.run)

    def test_nonfinite_classifier(self):
        coef=self.coef[:]
        coef[2]=float("nan")
        with self.assertRaises(ValueError):
            c.export_classifier(self.classifiers,self.run,coef,self.intercept)

    def test_preview_excludes_known_groups_and_duplicates(self):
        create_batch(self.reviews,"fcb-100","fcb-100","negative",99,unlabelled=True)
        create_batch(self.reviews,"fcb-200","fcb-200","positive",98,unlabelled=True,bmp=self.blobs[0])
        create_batch(self.reviews,"fcb-201","fcb-201","positive",97,unlabelled=True)
        report=c.verify_training_dataset(self.dataset,self.run,exact=True)
        with contextlib.redirect_stdout(io.StringIO()):
            rows=c.stage_unseen(self.reviews,self.dataset,report,self.run,self.root/"candidates")
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["group"],"fcb-201")

    def test_preview_galleries_only(self):
        create_batch(self.reviews,"manual","manual-group","negative",99,unlabelled=True)
        report=c.verify_training_dataset(self.dataset,self.run,exact=True)
        with contextlib.redirect_stdout(io.StringIO()):
            rows=c.stage_unseen(self.reviews,self.dataset,report,self.run,self.root/"candidates")
        self.assertEqual(rows,[])

    def _stage_local(self, names):
        report=c.verify_training_dataset(self.dataset,self.run,exact=True)
        with contextlib.redirect_stdout(io.StringIO()):
            return c.stage_unseen(self.reviews,self.dataset,report,self.run,
                                  self.root/"candidates",local_batches=names)

    def test_local_explicit_only(self):
        for name,seed in (("local-test-01",50),("local-test-02",51),("fcb-299",52)):
            create_batch(self.reviews,name,name,"positive",seed,unlabelled=True)
        rows=self._stage_local(["local-test-02","local-test-01"])
        self.assertEqual([r["group"] for r in rows],["local-test-02","local-test-01"])

    def test_local_not_implicitly_selected(self):
        name="local-test-01"
        create_batch(self.reviews,name,name,"positive",65,unlabelled=True)
        report=c.verify_training_dataset(self.dataset,self.run,exact=True)
        with contextlib.redirect_stdout(io.StringIO()):
            rows=c.stage_unseen(self.reviews,self.dataset,report,self.run,self.root/"candidates")
        self.assertEqual(rows,[])

    def test_local_duplicate_candidate_filtered(self):
        name="local-test-01"
        create_batch(self.reviews,name,name,"positive",50,unlabelled=True,bmp=self.blobs[0])
        self.assertEqual(self._stage_local([name]),[])

    def test_local_already_labelled_group_rejected(self):
        name="local-test-01"
        create_batch(self.dataset,"already-labelled",name,"positive",50)
        create_batch(self.reviews,name,name,"positive",51,unlabelled=True)
        report=c.verify_training_dataset(self.dataset,self.run,exact=False)
        with self.assertRaisesRegex(ValueError,"already labelled"):
            c.stage_unseen(self.reviews,self.dataset,report,self.run,self.root/"candidates",local_batches=[name])

    def test_local_wrong_group_rejected(self):
        name="local-test-01"
        create_batch(self.reviews,name,"other-group","positive",50,unlabelled=True)
        with self.assertRaisesRegex(ValueError,"identifiers must match"):
            self._stage_local([name])

    def test_local_invalid_name_rejected(self):
        with self.assertRaises(ValueError):
            self._stage_local(["../outside"])

    def test_local_duplicate_batch_rejected(self):
        name="local-test-01"
        create_batch(self.reviews,name,name,"positive",50,unlabelled=True)
        with self.assertRaisesRegex(ValueError,"Duplicate local test batch"):
            self._stage_local([name,name])

    def test_local_report_and_validation(self):
        name="local-test-01"
        raw,_=create_batch(self.reviews,name,name,"positive",50,unlabelled=True)
        rows=self._stage_local([name])
        artifact,_=c.export_classifier(self.classifiers,self.run,self.coef,self.intercept)
        _,doc=c.find_classifier(self.classifiers,self.run)
        preview=c.preview_report(artifact,doc,rows,vector_matrix(1))
        pid,_=c.write_new_json(self.previews,"preview",preview)
        loaded=c.load_preview(self.previews,pid,self.run,artifact)
        create_batch(self.dataset,"local-labelled",name,"positive",50,bmp=raw)
        later=c.verify_training_dataset(self.dataset,self.run,exact=False)
        result=c.preview_validation(loaded,self.dataset,later)
        self.assertTrue(result["complete"])
        self.assertEqual((result["tp"],result["fp"],result["fn"],result["tn"]),(1,0,0,0))

    def test_preview_validate_labels(self):
        raw,_=create_batch(self.reviews,"fcb-201","fcb-201","positive",97,unlabelled=True)
        report=c.verify_training_dataset(self.dataset,self.run,exact=True)
        with contextlib.redirect_stdout(io.StringIO()):
            rows=c.stage_unseen(self.reviews,self.dataset,report,self.run,self.root/"candidates")
        artifact,_=c.export_classifier(self.classifiers,self.run,self.coef,self.intercept)
        _,doc=c.find_classifier(self.classifiers,self.run)
        preview=c.preview_report(artifact,doc,rows,vector_matrix(1))
        pid,_=c.write_new_json(self.previews,"preview",preview)
        loaded=c.load_preview(self.previews,pid,self.run,artifact)
        self.assertEqual(loaded["ranked"][0]["tier"],"candidate")
        self.assertFalse(c.preview_validation(loaded,self.dataset,report)["complete"])
        create_batch(self.dataset,"labelled-now","fcb-201","positive",97,bmp=raw)
        later=c.verify_training_dataset(self.dataset,self.run,exact=False)
        result=c.preview_validation(loaded,self.dataset,later)
        self.assertTrue(result["complete"])
        self.assertEqual((result["tp"],result["fp"],result["fn"],result["tn"]),(1,0,0,0))
        self.assertEqual(result["precision"],1)


class ProtocolTests(unittest.TestCase):
    def test_verify_parameters(self):
        coef=[1.,-1.]+[0.0]*382
        scores=[1.1,-.9,.1,.1]
        blob=struct.pack("<389d",*coef,.1,*scores)
        got,intercept,parity=c.verify_parameters(blob,vector_matrix(4),4)
        self.assertEqual(got,coef)
        self.assertAlmostEqual(intercept,.1)
        self.assertEqual(parity,scores)

    def test_bad_score(self):
        coef=[1.,-1.]+[0.0]*382
        blob=struct.pack("<389d",*coef,.1,0.,-.9,.1,.1)
        with self.assertRaisesRegex(ValueError,"reproduce"):
            c.verify_parameters(blob,vector_matrix(4),4)

    def test_bad_length(self):
        with self.assertRaises(ValueError):
            c.verify_parameters(b"bad",vector_matrix(4),4)

    def test_single_feature(self):
        self.assertEqual(len(list(c.feature_rows(vector_matrix(1),1))),1)

    def test_bad_feature(self):
        with self.assertRaises(ValueError):
            list(c.feature_rows(bytes(384*4),1))


if __name__=="__main__":
    unittest.main()
