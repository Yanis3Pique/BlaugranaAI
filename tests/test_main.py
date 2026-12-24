import contextlib
import io
import unittest
from main import main
from src.blaugrana.security.policy import GALLERY_URL, LIVE_NETWORK_ENABLED, WALLPAPER_ENABLED

class MainTests(unittest.TestCase):
    def test_offline_status(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(['status']), 0)
        self.assertIn('OFFLINE ONLY', out.getvalue())
        self.assertFalse(LIVE_NETWORK_ENABLED)
        self.assertFalse(WALLPAPER_ENABLED)

    def test_accepted_url(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(['validate-url', GALLERY_URL]), 0)
        self.assertIn('no connection made', out.getvalue())

    def test_denied_url(self):
        with contextlib.redirect_stderr(io.StringIO()) as out:
            self.assertEqual(main(['validate-url', 'https://example.com/']), 2)
        self.assertIn('REJECTED', out.getvalue())

    def test_no_live_command(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as exc:
                main(['run'])
        self.assertEqual(exc.exception.code, 2)
