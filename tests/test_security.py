"""Independent security acceptance against actual local Project X entry points.

All inputs are fictional; all HTTP traffic targets a randomly allocated
127.0.0.1 port and disposable storage. No live probes, external data or keys.
"""
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
from contextlib import closing
import sqlite3
import stat
import tempfile
import threading
import unittest
from urllib.parse import urlsplit

import core
from core import Workspace, InputError, MAX_BYTES, canon
from app import server

START='2025-01-01T00:00:00Z'
END='2025-01-01T00:01:00Z'
IP='192.0.2.25'
ROW={'timestamp':START,'src_ip':IP,'dst_ip':'198.51.100.10','domain':'updates.example.test',
     'kind':'alert','summary':'Fictional fixture','severity':1}
RAW=(json.dumps(ROW,separators=(',',':'))+'\r\n').encode()


def record(**changes):
    return (json.dumps({**ROW,**changes},separators=(',',':'))+'\n').encode()


class WorkspaceSecurity(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='project-x-security-')
        self.path=Path(self.temp.name)/'private'/'workspace.sqlite'
        self.w=Workspace(self.path)

    def tearDown(self):
        self.temp.cleanup()

    def populate(self):
        self.w.ingest('site-a','siem','a.jsonl',RAW)
        self.w.ingest('site-b','siem','b.jsonl',RAW)
        first=self.w.search('site-a','ip',IP,START,END)['events'][0]
        second=self.w.search('site-b','ip',IP,START,END)['events'][0]
        return first,second

    def test_site_separation_query_and_case_evidence(self):
        first,second=self.populate()
        self.assertNotEqual(first['id'],second['id'])
        self.assertEqual(self.w.search('site-a','ip',IP,START,END)['total'],1)
        self.assertEqual(self.w.search('site-a','all','',START,END)['total'],1)
        self.assertEqual(self.w.search('unknown','ip',IP,START,END)['total'],0)
        with self.assertRaises(InputError): self.w.search("site-a' OR 1=1",'all','',START,END)
        self.assertEqual(self.w.search('site-a','user',"' OR 1=1 --",START,END)['total'],0)
        case=self.w.case(first['id'],'Fixture case')['case']['id']
        with self.assertRaises(InputError): self.w.add_evidence(case,second['id'])
        self.assertEqual([x['id'] for x in self.w.detail(case)['evidence']],[first['id']])

    def test_bounds_and_reject_invalid_inputs_without_persisting(self):
        initial=self.w.overview()['counts']['events']
        with self.assertRaises(InputError): self.w.ingest('site-a','unknown','bad.bin',b'x')
        with self.assertRaises(InputError): self.w.ingest('site-a','siem','oversize.bin',b'x'*(MAX_BYTES+1))
        with self.assertRaises(InputError): self.w.ingest('site-a','siem','invalid.jsonl',b'broken JSON\n')
        with self.assertRaises(InputError): self.w.ingest('site-a','pcap','invalid.pcap',b'\x00'*24)
        with self.assertRaises(InputError): self.w.search('site-a','all','',END,START)
        with self.assertRaises(InputError): self.w.search('site-a','ip',IP,START,END,limit=101)
        with self.assertRaises(InputError): self.w.search('site-a','ip',IP,START,END,offset=-1)
        self.assertEqual(initial,self.w.overview()['counts']['events'])

    def test_duplicate_json_names_are_not_accepted_as_evidence(self):
        raw=b'{"timestamp":"2025-01-01T00:00:00Z","src_ip":"192.0.2.25","src_ip":"198.51.100.10"}\n'
        with self.assertRaises(InputError): self.w.ingest('site-a','siem','ambiguous.jsonl',raw)
        self.assertEqual(self.w.overview()['counts']['events'],0)

    @unittest.skipUnless(os.name=='posix','POSIX permission assertion; Windows ACLs require separate validation')
    def test_private_storage_modes(self):
        self.w.ingest('site-a','siem','a.jsonl',RAW)
        self.assertEqual(stat.S_IMODE(self.path.parent.stat().st_mode)&0o077,0)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode)&0o077,0)
        with self.w.db() as c:
            c.execute('BEGIN');c.execute('SELECT count(*) FROM events').fetchone()
            for f in self.path.parent.iterdir():
                if f.is_file():self.assertEqual(stat.S_IMODE(f.stat().st_mode)&0o077,0,f.name)

    def test_source_hash_and_restart_persistence_with_raw_corruption(self):
        first,_=self.populate()
        case=self.w.case(first['id'],'Fixture case')['case']['id']
        self.w.disposition(case,'investigate','Review retained evidence')
        task=self.w.task(case,'Verify retained logs','Analyst')['tasks'][0]['id']
        self.w.verify_task(case,task,'Synthetic retest recorded')
        source=self.w.source(first['id'])
        self.assertEqual(source['content'].encode(),RAW)
        self.assertEqual(source['record_digest'],hashlib.sha256(RAW).hexdigest())
        self.assertEqual(source['artifact_digest'],hashlib.sha256(RAW).hexdigest())
        reopened=Workspace(self.path)
        detail=reopened.detail(case)
        self.assertEqual(detail['case']['status'],'investigate')
        self.assertEqual(detail['tasks'][0]['status'],'reviewed')
        self.assertGreaterEqual(len(detail['audit']),4)
        report=reopened.report(case)
        self.assertEqual(report['sha256'],hashlib.sha256(canon(report['report']).encode()).hexdigest())
        with closing(sqlite3.connect(self.path)) as c, c:
            c.execute('UPDATE imports SET raw=? WHERE id=?',(RAW+b'x',first['import_id']))
        with self.assertRaises(InputError): reopened.source(first['id'])
        with self.assertRaises(InputError): reopened.report(case)
        with closing(sqlite3.connect(self.path)) as c, c:
            c.execute('UPDATE imports SET raw=? WHERE id=?',(RAW,first['import_id']))
        self.assertEqual(reopened.report(case)['sha256'],report['sha256'])

    def test_normalized_index_mutation_fails_closed(self):
        first,_=self.populate(); case=self.w.case(first['id'],'Fixture case')['case']['id']
        with closing(sqlite3.connect(self.path)) as c, c:
            c.execute('UPDATE events SET summary=?,src=? WHERE id=?',('changed evidence','198.51.100.99',first['id']))
        # Raw and record hashes are intentionally untouched. The normalized
        # projection must not be presented as verified or silently omitted.
        checks={'source':lambda:self.w.source(first['id']), 'report':lambda:self.w.report(case),
                'assist':lambda:self.w.assist(case), 'detail':lambda:self.w.detail(case),
                'all search':lambda:self.w.search('site-a','all','',START,END),
                'exact search old IP':lambda:self.w.search('site-a','ip',IP,START,END)}
        for label,fn in checks.items():
            with self.subTest(check=label),self.assertRaises(InputError): fn()

    def test_deleted_or_mis_scoped_normalized_events_cannot_silently_omit_evidence(self):
        first,_=self.populate()
        with closing(sqlite3.connect(self.path)) as c, c:
            c.execute("UPDATE events SET site='site-b' WHERE id=?",(first['id'],))
        with self.assertRaises(InputError):self.w.search('site-a','ip',IP,START,END)
        with self.assertRaises(InputError):self.w.search('site-b','ip',IP,START,END)
        with closing(sqlite3.connect(self.path)) as c, c:
            c.execute("UPDATE events SET site='site-a' WHERE id=?",(first['id'],))
            c.execute('DELETE FROM events WHERE id=?',(first['id'],))
        with self.assertRaises(InputError):self.w.search('site-a','all','',START,END)


class LoopbackSecurity(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='project-x-http-security-')
        self.w=Workspace(Path(self.temp.name)/'private'/'workspace.sqlite')
        self.httpd,url=server(self.w,0)
        self.thread=threading.Thread(target=self.httpd.serve_forever,daemon=True)
        self.thread.start()
        parsed=urlsplit(url);self.port=parsed.port;self.origin=f'http://127.0.0.1:{self.port}'
        self.bootstrap=parsed.path+'?'+parsed.query
        self.cookie=None

    def tearDown(self):
        self.httpd.shutdown();self.httpd.server_close();self.thread.join(timeout=3);self.temp.cleanup()

    def request(self,path,method='GET',headers=None,body=None):
        conn=http.client.HTTPConnection('127.0.0.1',self.port,timeout=3)
        try:
            conn.request(method,path,body=body,headers=headers or {})
            r=conn.getresponse();data=r.read();out=(r.status,dict(r.getheaders()),data)
            return out
        finally:conn.close()

    def login(self):
        code,headers,_=self.request(self.bootstrap)
        self.assertEqual(code,303)
        self.assertEqual(headers.get('Location'),'/')
        self.assertIn('HttpOnly',headers['Set-Cookie'])
        self.assertIn('SameSite=Strict',headers['Set-Cookie'])
        self.assertEqual(headers.get('Referrer-Policy'),'no-referrer')
        self.cookie=headers['Set-Cookie'].split(';',1)[0]
        return {'Cookie':self.cookie}

    def valid_body(self):
        return json.dumps({'site':'site-a','format':'siem','name':'fixture.jsonl',
                           'base64':base64.b64encode(RAW).decode()}).encode()

    def post_headers(self,auth): return {**auth,'Origin':self.origin,'Content-Type':'application/json'}

    def test_auth_host_and_browser_security_headers(self):
        self.assertEqual(self.httpd.server_address[0],'127.0.0.1')
        for p in ('/','/api/overview','/api/search','/api/source','/api/case','/api/assist','/api/report'):
            self.assertEqual(self.request(p)[0],401,p)
        self.assertEqual(self.request('/api/import','POST',body=self.valid_body())[0],401)
        self.assertEqual(self.request('/session?token=wrong')[0],401)
        self.assertEqual(self.request(self.bootstrap,headers={'Host':'invalid.example'})[0],403)
        auth=self.login()
        code,headers,_=self.request('/api/overview',headers=auth)
        self.assertEqual(code,200)
        self.assertEqual(headers.get('Cache-Control'),'no-store')
        self.assertEqual(headers.get('X-Content-Type-Options'),'nosniff')
        self.assertEqual(headers.get('Referrer-Policy'),'no-referrer')
        self.assertIn("frame-ancestors 'none'",headers.get('Content-Security-Policy',''))
        self.assertIn("script-src 'self'",headers.get('Content-Security-Policy',''))
        self.assertNotIn('Access-Control-Allow-Origin',headers)
        self.assertEqual(self.request('/api/overview',headers={**auth,'Host':'invalid.example'})[0],403)
        self.assertEqual(self.request('/api/overview',headers={'Cookie':'px_session=wrong'})[0],401)
        self.assertEqual(self.request('/api/overview',headers=auth|{'Sec-Fetch-Site':'cross-site'})[0],403)

    def test_mutations_require_exact_origin_and_json_and_do_not_bypass_auth(self):
        auth=self.login();raw=self.valid_body()
        for bad in ({'Content-Type':'application/json'}, {'Origin':'null','Content-Type':'application/json'},
                    {'Origin':'https://invalid.example','Content-Type':'application/json'},
                    {'Origin':self.origin,'Content-Type':'text/plain'}):
            self.assertEqual(self.request('/api/import','POST',auth|bad,raw)[0],403)
        self.assertEqual(self.w.overview()['counts']['events'],0)
        self.assertEqual(self.request('/api/import','POST',self.post_headers(auth),raw)[0],200)
        self.assertEqual(self.w.overview()['counts']['events'],1)
        self.assertEqual(self.request('/api/import','PUT',self.post_headers(auth),raw)[0],405)

    def test_request_bounds_and_malformed_json_denied_without_mutation(self):
        auth=self.login();headers=self.post_headers(auth)
        for override,status in [({'Content-Length':str(MAX_BYTES*4//3+2049)},413),
                                ({'Content-Length':'-1'},413),({'Content-Length':'bad'},400),
                                ({'Transfer-Encoding':'chunked'},400)]:
            self.assertEqual(self.request('/api/import','POST',headers|override,b'')[0],status)
        duplicate=b'{"site":"site-b",'+self.valid_body()[1:]
        for body in (b'[]',b'null',b'not JSON',b'{"site":"a","format":"siem","name":"x","base64":"!!"}',duplicate):
            self.assertEqual(self.request('/api/import','POST',headers,body)[0],400)
        self.assertEqual(self.w.overview()['counts']['events'],0)

    def test_duplicate_content_length_denied_before_processing(self):
        auth=self.login();headers=self.post_headers(auth);raw=self.valid_body()
        conn=http.client.HTTPConnection('127.0.0.1',self.port,timeout=3)
        try:
            conn.putrequest('POST','/api/import')
            for k,v in headers.items():conn.putheader(k,v)
            conn.putheader('Content-Length',str(len(raw)))
            conn.putheader('Content-Length',str(len(raw)+1));conn.endheaders(raw)
            r=conn.getresponse();r.read()
            self.assertIn(r.status,(400,413))
            self.assertEqual(self.w.overview()['counts']['events'],0)
        finally:conn.close()


    def test_bounded_connection_admission_recovers_without_network_stress(self):
        from app import MAX_CONNECTIONS
        auth=self.login()
        # Reserve the known disposable server's local admission slots instead
        # of sending a burst or holding numerous sockets open.
        acquired=0
        try:
            # The preceding login response may reach the client just before
            # its worker's finally block returns a slot. Wait strictly bounded
            # for that teardown rather than racing it on a faster client.
            for _ in range(MAX_CONNECTIONS):
                self.assertTrue(self.httpd.slots.acquire(timeout=2))
                acquired+=1
            self.assertEqual(self.request('/api/overview',headers=auth)[0],503)
        finally:
            for _ in range(acquired):self.httpd.slots.release()
        self.assertEqual(self.request('/api/overview',headers=auth)[0],200)


if __name__=='__main__':unittest.main()
