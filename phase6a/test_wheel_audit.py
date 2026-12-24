import hashlib
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile
from ml_wheel_audit import audit_one, audit, check_path

class WheelAuditTests(unittest.TestCase):
    def make_wheel(self, root, entries):
        path = root / "example-1.0-py3-none-any.whl"
        with ZipFile(path, "w") as archive:
            for name in entries:
                archive.writestr(name, "fixture")
        return path, hashlib.sha256(path.read_bytes()).hexdigest()

    def test_valid_and_hook_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, digest = self.make_wheel(Path(tmp), ["example/__init__.py", "hook.pth"])
            self.assertEqual(audit_one(path, digest), (2, ["hook.pth"]))

    def test_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, digest = self.make_wheel(Path(tmp), ["file.py"])
            with self.assertRaisesRegex(ValueError, "SHA256 mismatch"):
                audit_one(path, "0" * 64)

    def test_bad_path(self):
        for name in ["../bad.py", "/root.py", "a\\b.py", "a:b.py", "aux.txt", "a./foo", "a//b"]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                check_path(name)

    def test_case_collision(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, digest = self.make_wheel(Path(tmp), ["a.py", "A.py"])
            with self.assertRaisesRegex(ValueError, "Duplicate"):
                audit_one(path, digest)

    def test_unexpected_wheel(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path, digest = self.make_wheel(root, ["file.py"])
            (root / "unexpected.whl").touch()
            with self.assertRaisesRegex(ValueError, "unexpected"):
                audit(root, {path.name: digest})

if __name__ == "__main__":
    unittest.main()
