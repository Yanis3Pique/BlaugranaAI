import html
import unittest
from unittest.mock import patch
from src.blaugrana import photo_discovery as p
from src.blaugrana.security.url_policy import PolicyViolation

HOST = 'https://www.fcbarcelona.com'
ID = '248ead68-7664-41ee-938f-455366df13da'
ID2 = 'a5d035f8-efa7-4b3d-996c-9ced121352d9'
BASE = HOST + '/photo-resources/2024/05/28/' + ID + '/25-Lounge-VIP.jpeg'
OTHER = HOST + '/photo-resources/2023/03/24/' + ID2 + '/_MGA9864.jpg'

def img(url):
    return '<img src="' + html.escape(url, quote=True) + '">'

def discover(markup):
    return p.discover_photos(markup.encode('utf-8'))

class PhotoTests(unittest.TestCase):
    def test_observed_site_path(self):
        c = p.validate_photo_url(BASE+'?width=1280&height=560')
        self.assertEqual((c.asset_id,c.width,c.height),(ID,1280,560))
    def test_legacy_path(self):
        c=p.validate_photo_url(BASE.replace('/photo-resources/','/photo-resources/fcbarcelona/photo/'))
        self.assertEqual(c.asset_id,ID)
    def test_no_query_and_case_extension(self):
        self.assertIsNone(p.validate_photo_url(BASE[:-4]+'JPG').width)
    def test_reject_hosts(self):
        for host in ('http://www.fcbarcelona.com','https://www.fcbarcelona.com.evil.test','https://www.fcbarcelona.com:443','https://evil.test@www.fcbarcelona.com','https://127.0.0.1','https://www.fcbarcelona.com.'):
            with self.subTest(host=host), self.assertRaises(PolicyViolation):
                p.validate_photo_url(BASE.replace(HOST,host))
    def test_reject_paths(self):
        for path in (BASE.replace('2024/05/28','2024/02/30'),BASE.replace(ID,'not-an-id'),BASE.replace('/photo-resources/','/documents/'),BASE.replace('25-Lounge','../25-Lounge'),BASE.replace('25-Lounge','%2e%2e'),BASE.replace('25-Lounge','a\\b'),BASE+'.exe',BASE.replace('.jpeg','.svg')):
            with self.subTest(path=path), self.assertRaises(PolicyViolation):
                p.validate_photo_url(path)
    def test_reject_query(self):
        for query in ('?', '?width=0','?width=-1','?width=01','?width=8193','?width=8192&height=8192','?width=100&width=200','?url=https://evil.test','?width=100&','?width=100;foo=1','?width=%31','?width=100#x','?width=100\n'):
            with self.subTest(query=query), self.assertRaises(PolicyViolation):
                p.validate_photo_url(BASE+query)
    def test_lazy_variant_selection(self):
        small=BASE+'?width=640&height=280'; big=BASE+'?width=1280&height=560'
        markup='<picture><source srcset="" data-image-src="'+html.escape(small+', '+big+' 2x',quote=True)+'"><img src="'+html.escape(small)+'"></picture>'
        self.assertEqual(discover(markup)[0].url,big)
    def test_root_relative_and_duplicates(self):
        self.assertEqual([x.url for x in discover(img(BASE[len(HOST):])+img(BASE)+img(OTHER))],[BASE,OTHER])
    def test_data_src_and_srcset(self):
        self.assertEqual(discover('<img data-src="'+BASE+'" srcset="'+BASE+'?width=1920 1920w">')[0].url,BASE+'?width=1920')
    def test_ignores_unrelated_and_inert(self):
        for markup in ('<script>'+img(BASE)+'</script>', '<template>'+img(BASE)+'</template>', '<!--'+img(BASE)+'-->', '<a href="'+BASE+'">x</a>', '<svg>'+img(BASE)+'</svg>', '<div data-src="'+BASE+'"></div>', '<img src="'+BASE+'" src="'+OTHER+'">'):
            with self.subTest(markup=markup):
                self.assertEqual([x.url for x in discover(markup+img(OTHER))],[OTHER])
    def test_base_override_ignored(self):
        self.assertEqual(discover('<base href="https://evil.test/">'+img(BASE[len(HOST):]))[0].url,BASE)
    def test_malformed_srcset_ignored(self):
        self.assertEqual([x.url for x in discover('<img srcset="data:image/png;base64,abc, '+BASE+' 2x">'+img(OTHER))],[OTHER])
    def test_conflicting_asset_paths(self):
        with self.assertRaises(p.PhotoDiscoveryError):
            discover(img(BASE)+img(BASE.replace('25-Lounge-VIP','different')))
    def test_no_candidates_error(self):
        with self.assertRaises(p.PhotoDiscoveryError):
            discover('<html>nothing</html>')
    def test_invalid_input(self):
        for value in (b'', b'\xff', b'\0', 'text', bytearray(b'abc'), b'x'*(p.LIMITS.max_html_bytes+1)):
            with self.subTest(type=type(value)), self.assertRaises(p.PhotoDiscoveryError):
                p.discover_photos(value)
    def test_utf8_bom(self):
        self.assertEqual(p.discover_photos(b'\xef\xbb\xbf'+img(BASE).encode())[0].url,BASE)
    def test_asset_budget(self):
        with patch.object(p,'MAX_PHOTOS',1), self.assertRaises(p.PhotoDiscoveryError):
            discover(img(BASE)+img(OTHER))
    def test_variant_budget(self):
        with patch.object(p,'MAX_VARIANTS',1), self.assertRaises(p.PhotoDiscoveryError):
            discover(img(BASE)+img(BASE+'?width=100'))
    def test_tag_budget(self):
        with patch.object(p,'MAX_TAGS',1), self.assertRaises(p.PhotoDiscoveryError):
            discover('<div>'+img(BASE))
    def test_attribute_budget(self):
        with patch.object(p,'MAX_ATTR',10), self.assertRaises(p.PhotoDiscoveryError):
            discover(img(BASE))
    def test_no_network(self):
        with patch('socket.socket',side_effect=AssertionError('network')), patch('socket.getaddrinfo',side_effect=AssertionError('DNS')):
            self.assertEqual(discover(img(BASE))[0].url,BASE)
