import unittest
from src.blaugrana.security.policy import GALLERY_URL
from src.blaugrana.security.url_policy import (
    PolicyViolation, validate_gallery_url, validate_resolved_ip,
)

class URLTests(unittest.TestCase):
    def test_allowed_urls(self):
        for url in (GALLERY_URL, GALLERY_URL + '/',
                    GALLERY_URL + '/4620708/photos-from-the-win-over-manchester-city'):
            with self.subTest(url=url):
                self.assertEqual(validate_gallery_url(url), url)

    def test_rejected_urls(self):
        cases = [None, '', 'http://www.fcbarcelona.com/en/football/first-team/photos',
                 'file:///C:/Windows/system.ini', 'https://localhost/',
                 'https://127.0.0.1/', 'https://[::1]/',
                 'https://www.fcbarcelona.com.evil.example/en/football/first-team/photos',
                 'https://evil.example@www.fcbarcelona.com/en/football/first-team/photos',
                 GALLERY_URL.replace('.com/', '.com:443/'),
                 GALLERY_URL.replace('.com/', '.com./'),
                 GALLERY_URL.replace('.com/', '.com\\/'),
                 GALLERY_URL.replace('.com/', '.com%2f/'),
                 GALLERY_URL.replace('barcelona', 'barcelоna'),
                 GALLERY_URL + '/../../login', GALLERY_URL + '/%2e%2e',
                 GALLERY_URL + '?url=https://evil.example', GALLERY_URL + '#x',
                 GALLERY_URL + '?', GALLERY_URL + '#', GALLERY_URL + '\n',
                 '\t' + GALLERY_URL, GALLERY_URL + ' ', GALLERY_URL + '\x00',
                 GALLERY_URL + '/1/' + 'a'*2048,
                 GALLERY_URL + '/abc/slug', GALLERY_URL + '/1/slug.exe',
                 'https://www.fcbarcelona.com/en/login']
        for url in cases:
            with self.subTest(url=url):
                with self.assertRaises(PolicyViolation):
                    validate_gallery_url(url)

class IPTests(unittest.TestCase):
    def test_public_addresses(self):
        for addr in ('8.8.8.8', '1.1.1.1', '2606:4700:4700::1111'):
            with self.subTest(addr=addr):
                self.assertEqual(validate_resolved_ip(addr), addr)

    def test_nonpublic_addresses(self):
        for addr in ('127.0.0.1', '10.0.0.1', '192.168.1.1', '172.16.0.1',
                     '169.254.169.254', '100.64.0.1', '0.0.0.0', '224.0.0.1',
                     '255.255.255.255', '192.0.2.1', '::', '::1', 'fc00::1',
                     'fe80::1', 'ff02::1', '::ffff:127.0.0.1', '::ffff:10.0.0.1',
                     '2001:db8::1', 'fe80::1%12', '64:ff9b::a00:1',
                     '2002:7f00:1::', 'not-an-ip'):
            with self.subTest(addr=addr):
                with self.assertRaises(PolicyViolation):
                    validate_resolved_ip(addr)

if __name__ == '__main__':
    unittest.main()
