import unittest
from unittest.mock import patch

from src.blaugrana.gallery_discovery import (
    DiscoveryError, Gallery, discover_galleries, MAX_GALLERIES,
)
from src.blaugrana.security.policy import GALLERY_URL, GALLERY_ROOT, LIMITS

CITY = GALLERY_URL + '/4620708/photos-from-the-win-over-manchester-city'
CELTA = GALLERY_URL + '/4619420/photos-from-the-win-over-celta'


def link(url):
    return f'<a href="{url}">gallery</a>'


def parse(*fragments):
    return discover_galleries(''.join(fragments).encode('utf-8'))


class GalleryDiscoveryTests(unittest.TestCase):
    def test_real_url_shapes_in_synthetic_html(self):
        self.assertEqual(parse(link(CITY), link(CELTA)), (
            Gallery('4620708', 'photos-from-the-win-over-manchester-city', CITY),
            Gallery('4619420', 'photos-from-the-win-over-celta', CELTA),
        ))

    def test_root_relative_and_duplicates(self):
        self.assertEqual(parse(link(CITY), link(CITY + '/'),
                               link(CITY.removeprefix('https://www.fcbarcelona.com'))),
                         parse(link(CITY)))

    def test_conflicting_gallery_id_fails(self):
        with self.assertRaises(DiscoveryError):
            parse(link(CITY), link(GALLERY_URL + '/4620708/different-slug'))

    def test_external_and_ambiguous_urls_ignored(self):
        urls = [CITY.replace('.com/', '.com.evil.test/'),
                CITY.replace('https://', 'http://'),
                CITY.replace('https:', ''), CITY.replace('.com/', '.com:443/'),
                CITY.replace('.com/', '.com@evil.test/'), CITY + '?a=1', CITY + '#x',
                CITY + '%2f', CITY + '\\', ' ' + CITY, CITY + '\n',
                GALLERY_URL + '/1/../slug', 'file:///C:/test.jpg',
                'javascript:alert(1)', 'data:text/html,hi',
                CITY.replace('barcelona', 'barcelоna'),
                GALLERY_URL + '/04620708/leading-zero']
        self.assertEqual(parse(link(CELTA), *(link(u) for u in urls)), parse(link(CELTA)))

    def test_index_other_team_and_relative_path_ignored(self):
        self.assertEqual(parse(link(CELTA), link(GALLERY_URL), link(GALLERY_URL+'/'),
                               link('4620708/photos-from-the-win-over-manchester-city'),
                               link(CITY.replace('first-team', 'women'))), parse(link(CELTA)))

    def test_base_href_ignored(self):
        self.assertEqual(parse('<base href="https://evil.test/">',
                               link(CITY.removeprefix('https://www.fcbarcelona.com'))),
                         parse(link(CITY)))

    def test_inert_elements_and_comments_ignored(self):
        snippets = ['<!--'+link(CITY)+'-->', '<script>'+link(CITY)+'</script>',
                    '<style>'+link(CITY)+'</style>', '<template>'+link(CITY)+'</template>',
                    '<textarea>'+link(CITY)+'</textarea>', '<noscript>'+link(CITY)+'</noscript>',
                    '<iframe>'+link(CITY)+'</iframe>']
        self.assertEqual(parse(*snippets, link(CELTA)), parse(link(CELTA)))

    def test_nested_template_ignored(self):
        self.assertEqual(parse('<template><template>', link(CITY), '</template>',
                               link(CITY), '</template>', link(CELTA)), parse(link(CELTA)))

    def test_duplicate_href_ignored(self):
        self.assertEqual(parse(f'<a href="{CITY}" href="{CELTA}">x</a>', link(CELTA)),
                         parse(link(CELTA)))

    def test_other_attributes_not_links(self):
        self.assertEqual(parse(f'<img src="{CITY}"><div data-url="{CITY}"></div>',
                               link(CELTA)), parse(link(CELTA)))

    def test_no_candidates_is_error(self):
        for html in (b'<html>Access denied</html>', b'<a href="https://evil.test">x</a>'):
            with self.subTest(html=html), self.assertRaises(DiscoveryError):
                discover_galleries(html)

    def test_invalid_input(self):
        for html in (None, '', b'', b'\xff', b'\x00', b'x'*(LIMITS.max_html_bytes+1)):
            with self.subTest(type=type(html)), self.assertRaises(DiscoveryError):
                discover_galleries(html)

    def test_utf8_bom(self):
        self.assertEqual(discover_galleries(b'\xef\xbb\xbf'+link(CITY).encode()), parse(link(CITY)))

    def test_gallery_limit(self):
        links = [link(f'{GALLERY_URL}/{i}/test') for i in range(1, MAX_GALLERIES+1)]
        self.assertEqual(len(parse(*links)), MAX_GALLERIES)
        with self.assertRaises(DiscoveryError):
            parse(*links, link(f'{GALLERY_URL}/9999/test'))

    def test_tag_budget(self):
        with patch('src.blaugrana.gallery_discovery.MAX_TAGS', 3):
            with self.assertRaises(DiscoveryError):
                parse(link(CITY), link(CELTA))

    def test_no_network(self):
        with patch('socket.socket', side_effect=AssertionError('unexpected network')), \
             patch('socket.getaddrinfo', side_effect=AssertionError('unexpected DNS')):
            self.assertEqual(len(parse(link(CITY))), 1)


if __name__ == '__main__':
    unittest.main()
