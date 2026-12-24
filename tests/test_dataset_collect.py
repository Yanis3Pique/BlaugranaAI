import unittest
from email.message import Message
from unittest.mock import patch
from types import SimpleNamespace
import time
from src.blaugrana.security import collector_worker as c
from src.blaugrana.security import http_transport as h
from src.blaugrana.dataset_collect import select_galleries

class Response:
    def __init__(self,body,media='image/jpeg',length=None,transfer=None,status=200):
        self.status=status; self.headers=Message(); self.headers['Content-Type']=media
        self.body=body; self.chunked=transfer=='chunked'
        if transfer: self.headers['Transfer-Encoding']=transfer
        if length is not None: self.headers['Content-Length']=str(length)
    def read1(self,n):
        part,self.body=self.body[:n],self.body[n:]; return part

class CollectorTests(unittest.TestCase):
    def read(self,response,image=True):
        return c.read_response(response,SimpleNamespace(settimeout=lambda n:None),h.RunBudget(),time.monotonic()+10,image)
    def test_sample(self):
        out=c.sample(list(range(45))); self.assertEqual(len(set(out)),8); self.assertEqual(out[:2],[0,1]); self.assertEqual(out[-1],44)
    def test_short_sample(self): self.assertEqual(c.sample([1,2]),[1,2])
    def test_body(self):
        blob=b'\xff\xd8\xffx'; self.assertEqual(self.read(Response(blob,length=len(blob))),(blob,'image/jpeg'))
    def test_chunked(self):
        blob=b'\xff\xd8\xffx'; self.assertEqual(self.read(Response(blob,transfer='chunked'))[0],blob)
    def test_ambiguous(self):
        with self.assertRaises(h.TransportError): self.read(Response(b'a',length=1,transfer='chunked'))
    def test_bad_signature(self):
        with self.assertRaises(h.TransportError): self.read(Response(b'MZ',length=2))
    def test_redirect(self):
        with self.assertRaises(h.TransportError): self.read(Response(b'a',length=1,status=302))
    def test_truncated(self):
        with self.assertRaises(h.TransportError): self.read(Response(b'\xff\xd8\xff',length=10))
    def test_oversize(self):
        with patch.object(c,'MAX_IMAGE',3):
            with self.assertRaises(h.TransportError): self.read(Response(b'\xff\xd8\xffx',transfer='chunked'))
    def test_reject_host_before_dns(self):
        with patch.object(h,'_resolve_ipv4') as dns:
            with self.assertRaises(ValueError): c.fetch('https://example.com/image.jpg',h.RunBudget(),True)
            dns.assert_not_called()
    def test_gallery_priority(self):
        base='https://www.fcbarcelona.com/en/football/first-team/photos/'
        result=select_galleries([base+'1/training-session',base+'2/photos-from-the-win',base+'3/barca-v-madrid'],2)
        self.assertEqual([x.gallery_id for x in result],['2','1'])

class CollectorRetryTests(unittest.TestCase):
    def test_timeout_retry(self):
        from src.blaugrana.dataset_collect import collect_with_retry
        from unittest.mock import Mock
        launch=Mock(side_effect=[c.CollectionTimeout('timeout'), ['ok']])
        with patch('src.blaugrana.dataset_collect.time.sleep') as sleep:
            self.assertEqual(collect_with_retry(launch,'gallery','url'),['ok'])
        self.assertEqual(launch.call_count,2)
        sleep.assert_called_once_with(3)
    def test_timeout_twice(self):
        from src.blaugrana.dataset_collect import collect_with_retry
        from unittest.mock import Mock
        launch=Mock(side_effect=c.CollectionTimeout('timeout'))
        with patch('src.blaugrana.dataset_collect.time.sleep'), self.assertRaises(c.CollectionTimeout):
            collect_with_retry(launch,'index')
        self.assertEqual(launch.call_count,2)
    def test_fail_closed(self):
        from src.blaugrana.dataset_collect import collect_with_retry
        from unittest.mock import Mock
        for error in (h.TransportError('HTTP 429'), RuntimeError('Cleanup failed'), RuntimeError('Worker exceeded hard deadline')):
            launch=Mock(side_effect=error)
            with self.assertRaises(type(error)), patch('src.blaugrana.dataset_collect.time.sleep') as sleep:
                collect_with_retry(launch,'gallery','url')
            self.assertEqual(launch.call_count,1)
            sleep.assert_not_called()
    def test_fetch_timeout_classified(self):
        with patch.object(c,'_fetch',side_effect=TimeoutError('read timed out')):
            with self.assertRaises(c.CollectionTimeout): c.fetch('url',h.RunBudget())
    def test_fetch_policy_not_classified(self):
        with patch.object(c,'_fetch',side_effect=h.TransportError('HTTP 403')):
            with self.assertRaises(h.TransportError): c.fetch('url',h.RunBudget())
    def test_landscape_priority(self):
        portrait=SimpleNamespace(width=862,height=1146)
        low=SimpleNamespace(width=624,height=368)
        landscape=SimpleNamespace(width=3200,height=1400)
        unknown=SimpleNamespace(width=None,height=None)
        self.assertEqual(c.sample_wallpapers([portrait,low,unknown,landscape]),[landscape,unknown,portrait,low])
    def test_landscape_bounded(self):
        items=[SimpleNamespace(width=1920+i,height=1080) for i in range(20)]
        out=c.sample_wallpapers(items+[SimpleNamespace(width=624,height=368)])
        self.assertEqual(len(out),8)
        self.assertTrue(all(x in items for x in out))
