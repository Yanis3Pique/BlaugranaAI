import hashlib
import math
from pathlib import Path
import struct
import tempfile
import unittest
from zipfile import ZipFile

from src.blaugrana.security import ml_pinned_stage as s


class StageTests(unittest.TestCase):
    def wheel(self, root, name, entries):
        path = root / name
        with ZipFile(path, "w") as archive:
            for n, content in entries:
                archive.writestr(n, content)
        return path.name, hashlib.sha256(path.read_bytes()).hexdigest()

    def fixture(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        wh = root / "wheels"
        wh.mkdir()
        return wh, root / "dest"

    def test_hash_pinned_staging_skips_hooks(self):
        wh, dest = self.fixture()
        name, digest = self.wheel(wh, "demo.whl", [
            ("demo/__init__.py", "pass"), ("demo.pth", "import unsafe"),
            ("demo-1.0.data/purelib/extra.py", "pass"),
            ("demo-1.0.data/scripts/cli.exe", "data"),
            ("demo-1.0.dist-info/METADATA", "Version: 1.0"),
        ])
        s.stage_wheels(wh, {name:digest}, dest)
        self.assertEqual((dest / "demo/__init__.py").read_bytes(), b"pass")
        self.assertTrue((dest / "extra.py").exists())
        self.assertTrue((dest / "demo-1.0.dist-info/METADATA").exists())
        self.assertFalse((dest / "demo.pth").exists())
        self.assertFalse((dest / "cli.exe").exists())

    def test_hash_mismatch(self):
        wh, dest = self.fixture()
        name, _ = self.wheel(wh, "demo.whl", [("demo.py", "bad")])
        with self.assertRaisesRegex(RuntimeError, "SHA256 mismatch"):
            s.stage_wheels(wh, {name:"0"*64}, dest)

    def test_paths(self):
        for name in ("../escape", "/absolute", "a\\b", "C:x", "a//b", "aux.txt", "foo."):
            with self.subTest(name=name), self.assertRaises(RuntimeError):
                s.safe_parts(name)

    def test_cross_wheel_collision(self):
        wh, dest = self.fixture()
        a = self.wheel(wh, "a.whl", [("module.py", "x")])
        b = self.wheel(wh, "b.whl", [("MODULE.py", "y")])
        with self.assertRaisesRegex(RuntimeError, "collision"):
            s.stage_wheels(wh, dict([a,b]), dest)

    def test_extra_wheel(self):
        wh, dest = self.fixture()
        a = self.wheel(wh, "a.whl", [("a.py", "x")])
        self.wheel(wh, "b.whl", [("b.py", "y")])
        with self.assertRaisesRegex(RuntimeError, "unexpected"):
            s.stage_wheels(wh, dict([a]), dest)

    def test_model_wrong_hash(self):
        wh, dest = self.fixture()
        source = wh / "model.safetensors"
        source.write_bytes(b"fixture")
        with self.assertRaisesRegex(RuntimeError, "model SHA256 mismatch"):
            s.stage_model(source, dest)

    def test_manifest_wrong_hash(self):
        wh, _ = self.fixture()
        path = wh / "manifest.json"
        path.write_text("{}")
        with self.assertRaisesRegex(RuntimeError, "manifest SHA256 mismatch"):
            s.read_manifest(path)


class EmbeddingTests(unittest.TestCase):
    def fixture(self):
        a = [1.0]+[0.0]*383
        b = [0.0,1.0]+[0.0]*382
        return a,b,a[:]

    def pack(self, vectors):
        return struct.pack("<1152f", *(x for v in vectors for x in v))

    def test_valid(self):
        repeat, difference = s.validate_embeddings(self.pack(self.fixture()))
        self.assertEqual(repeat,0)
        self.assertAlmostEqual(difference,math.sqrt(2))

    def test_wrong_size(self):
        with self.assertRaisesRegex(RuntimeError, "byte length"):
            s.validate_embeddings(b"123")

    def test_nan(self):
        a,b,c = self.fixture()
        a[1] = float("nan")
        with self.assertRaisesRegex(RuntimeError, "Nonfinite"):
            s.validate_embeddings(self.pack((a,b,c)))

    def test_bad_norm(self):
        a,b,c = self.fixture()
        a[0]=2
        with self.assertRaisesRegex(RuntimeError, "norm"):
            s.validate_embeddings(self.pack((a,b,c)))

    def test_repeat_wrong(self):
        a,b,c = self.fixture()
        with self.assertRaisesRegex(RuntimeError, "repeatability"):
            s.validate_embeddings(self.pack((a,b,b)))

    def test_distinct_wrong(self):
        a,b,c = self.fixture()
        with self.assertRaisesRegex(RuntimeError, "distinctness"):
            s.validate_embeddings(self.pack((a,a,a)))


if __name__ == "__main__":
    unittest.main()
