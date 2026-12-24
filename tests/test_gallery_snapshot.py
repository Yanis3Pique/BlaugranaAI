import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src.blaugrana import gallery_snapshot as s
from src.blaugrana.security import collector_worker as c

URL="https://www.fcbarcelona.com/en/football/first-team/photos/123/match-photos"
HTML=b'<!doctype html><script>window.gallery={}</script><img src="example.jpg">'
def metadata(blob):
    return [{"kind":"gallery-html","size":len(blob),"sha256":hashlib.sha256(blob).hexdigest()}]


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        (self.root/"writable").mkdir()

    def test_worker_fetches_one_html_only(self):
        with patch.object(c,"fetch",return_value=(HTML,"text/html")) as fetch:
            self.assertEqual(c.run(self.root,"inspect",URL),71)
        self.assertEqual(fetch.call_count,1)
        self.assertEqual(fetch.call_args.args[0],URL)
        self.assertFalse(fetch.call_args.kwargs.get("image",False))
        folder=self.root/"writable"
        self.assertEqual({p.name for p in folder.iterdir()},{"photo-00.bin","result.txt"})
        self.assertEqual(s.validate_output(json.loads((folder/"result.txt").read_bytes()),
                                           (folder/"photo-00.bin").read_bytes()),HTML)

    def test_worker_rejects_external_endpoint_before_fetch(self):
        with patch.object(c,"fetch") as fetch, self.assertRaises(ValueError):
            c.run(self.root,"inspect","https://example.com/")
        fetch.assert_not_called()

    def test_worker_respects_gates(self):
        with patch.object(c.policy,"LIVE_NETWORK_ENABLED",True),patch.object(c,"fetch") as fetch:
            with self.assertRaises(RuntimeError):
                c.run(self.root,"inspect",URL)
        fetch.assert_not_called()

    def test_reject_oversized_snapshot(self):
        with patch.object(c.policy,"LIMITS",type("Limits",(),{"max_html_bytes":4})()):
            with self.assertRaises(ValueError):
                s.validate_output(metadata(HTML),HTML)

    def test_reject_tamper(self):
        with self.assertRaises(ValueError):
            s.validate_output(metadata(HTML),HTML+b"x")

    def test_reject_invalid_utf8_or_nul(self):
        for blob in (b"\xff",b"<html>\0"):
            with self.assertRaises(ValueError):
                s.validate_output(metadata(blob),blob)

    def test_reject_noninteger_size(self):
        m=metadata(HTML)
        m[0]["size"]=float(len(HTML))
        with self.assertRaises(ValueError):
            s.validate_output(m,HTML)

    def test_save_inert_text_snapshot_and_repeat(self):
        path=s.save_snapshot(self.root/"snapshots","123",HTML)
        self.assertTrue(path.name.endswith(".html.txt"))
        self.assertEqual(path.read_bytes(),HTML)
        self.assertEqual(path,s.save_snapshot(self.root/"snapshots","123",HTML))

    def test_refuse_arbitrary_output_id(self):
        with self.assertRaises(ValueError):
            s.save_snapshot(self.root/"snapshots","../escape",HTML)

    def test_refuse_tampered_snapshot(self):
        path=s.save_snapshot(self.root/"snapshots","123",HTML)
        path.write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            s.save_snapshot(self.root/"snapshots","123",HTML)

    def test_limit_snapshot_count(self):
        parent=self.root/"snapshots"
        with patch.object(s,"MAX_SNAPSHOTS",1):
            s.save_snapshot(parent,"123",HTML)
            with self.assertRaises(ValueError):
                s.save_snapshot(parent,"124",HTML)

if __name__=="__main__":
    unittest.main()
