import math
from pathlib import Path
import random
import struct
import tempfile
import unittest

from src.blaugrana import ml_dataset as m
from src.blaugrana.dataset import Batch, InputPhoto
from src.blaugrana.security.canonical_bmp import encode_rgb24
import hashlib


def sample_rows():
    return [{"index":i, "group":f"group-{i//2}", "label":"positive" if i%2 else "negative",
             "batch":f"batch-{i}", "bmp_sha256":f"{i:064x}", "width":90,"height":90}
            for i in range(8)]


def features(n):
    rows = []
    for i in range(n):
        v = [0.0]*384
        v[i]=1.0
        rows.extend(v)
    return struct.pack(f"<{n*384}f",*rows)


class ProtocolTests(unittest.TestCase):
    def test_features(self):
        blob = features(8)
        self.assertEqual(m.validate_feature_matrix(blob,8),blob)
        with self.assertRaises(ValueError):
            m.validate_feature_matrix(blob,7)

    def test_invalid_norm(self):
        with self.assertRaisesRegex(ValueError,"norm"):
            m.validate_feature_matrix(bytes(2*384*4),2)

    def test_nonfinite(self):
        blob = struct.pack("<f",float("inf"))+features(2)[4:]
        with self.assertRaisesRegex(ValueError,"Nonfinite"):
            m.validate_feature_matrix(blob,2)

    def test_scores(self):
        blob = struct.pack("<6d",.1,.9,-2.,2.,.3,.7)
        self.assertEqual(m.validate_scores(blob,2),[(.1,.9),(-2.,2.),(.3,.7)])

    def test_prob_range(self):
        with self.assertRaisesRegex(ValueError,"probability"):
            m.validate_scores(struct.pack("<6d",.1,1.1,-2.,2.,.3,.7),2)

    def test_metadata(self):
        rows = sample_rows()
        raw = struct.unpack("<8B8H",m.training_metadata(rows))
        self.assertEqual(raw[:8],(0,1,0,1,0,1,0,1))
        self.assertEqual(raw[8:],(0,0,1,1,2,2,3,3))

    def test_insufficient_groups(self):
        rows=sample_rows()
        for row in rows:
            row["group"]="single"
        with self.assertRaisesRegex(ValueError,"groups"):
            m.training_metadata(rows)

    def test_metrics(self):
        result=m.metrics([0,1,1,0],[.1,.8,.2,.9],.5)
        self.assertEqual((result["tp"],result["fp"],result["fn"],result["tn"]),(1,1,1,1))
        self.assertAlmostEqual(result["f1"],.5)
        self.assertAlmostEqual(result["balanced_accuracy"],.5)

    def test_abstain_metrics(self):
        result=m.metrics([0,1],[.1,.2],.99)
        self.assertIsNone(result["precision"])
        self.assertEqual(result["recall"],0)
        self.assertEqual(result["f1"],0)

    def test_ap_ties(self):
        self.assertAlmostEqual(m.average_precision([0,1,0,1],[0.5]*4),.5)
        self.assertAlmostEqual(m.average_precision([0,1],[0,1]),1.0)

    def test_publish_no_overwrite(self):
        rows=sample_rows()
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/"runs"
            score=struct.pack("<24d",*([.25,.75]*4+[-.5,.5]*4+[.25,.75]*4))
            dest=m.publish(out,rows,features(8),score)
            self.assertEqual(set(x.name for x in dest.iterdir()),{"manifest.json","evaluation.json","features.f32","scores.f64"})
            self.assertEqual((dest/"features.f32").read_bytes(),features(8))
            with self.assertRaisesRegex(ValueError,"already exists"):
                m.publish(out,rows,features(8),score)


class SnapshotTests(unittest.TestCase):
    def make_batch(self,parent,i,solid=False):
        data=f"source {i}".encode()
        photo=InputPhoto(f"source{i}.jpg",hashlib.sha256(data).hexdigest(),data)
        rng=random.Random(i)
        rgb=bytes([i*40,0,0])*90*90 if solid else bytes(rng.randrange(256) for _ in range(90*90*3))
        batch=Batch("positive" if i%2 else "negative",f"group-{i}",f"batch-{i}")
        batch.add(photo,encode_rgb24(90,90,rgb))
        batch.publish(parent)

    def test_stages_validated_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent=Path(tmp)/"dataset"
            for i in range(4):
                self.make_batch(parent,i)
            dest=Path(tmp)/"images"
            rows=m.stage_dataset(parent,dest)
            self.assertEqual(len(rows),4)
            self.assertEqual([x["index"] for x in rows],list(range(4)))
            for row in rows:
                actual=hashlib.sha256((dest/f"{row['index']:04d}.bmp").read_bytes()).hexdigest()
                self.assertEqual(actual,row["bmp_sha256"])

    def test_cross_group_near_duplicate(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent=Path(tmp)/"dataset"
            for i in range(4):
                self.make_batch(parent,i,True)
            with self.assertRaisesRegex(ValueError,"near-duplicate"):
                m.stage_dataset(parent,Path(tmp)/"images")

    def test_insufficient_groups(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent=Path(tmp)/"dataset"
            for i in range(2):
                self.make_batch(parent,i)
            with self.assertRaisesRegex(ValueError,"groups"):
                m.stage_dataset(parent,Path(tmp)/"images")


if __name__=="__main__":
    unittest.main()
