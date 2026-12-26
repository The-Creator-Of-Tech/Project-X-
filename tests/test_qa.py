"""Independent QA for Project X. All data fictional; no external targets."""
import base64
import hashlib
import http.client
import ipaddress
import json
from contextlib import closing
import sqlite3
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import urlsplit, urlencode

from core import Workspace, InputError, canon, MAX_BYTES, MAX_ROWS
from app import server

T="2025-12-25T12:00:03Z"
START="2025-12-25T12:00:00Z"
END="2025-12-25T12:01:00Z"
SRC="192.0.2.10"; DST="192.0.2.20"

def sha(raw):return hashlib.sha256(raw).hexdigest()
def lines(*rows):return b"".join(json.dumps(r,sort_keys=True,separators=(",",":")).encode()+b"\n" for r in rows)
def zeek(**extra):return {"ts":1766664001,"id.orig_h":SRC,"id.resp_h":DST,"uid":"fictional-z1"}|extra
def eve(**extra):return {"timestamp":T,"event_type":"alert","src_ip":SRC,"dest_ip":DST,"alert":{"signature":"Fictional sensor observation","severity":2}}|extra
def windows(**extra):return {"System":{"EventID":4625,"TimeCreated":{"SystemTime":T},"Computer":"fixture-host","Channel":"Security"},"EventData":{"IpAddress":SRC,"TargetUserName":"fixture-user"}}|extra
def siem(**extra):return {"timestamp":T,"src_ip":SRC,"dst_ip":DST,"host":"fixture-host","user":"fixture-user","kind":"observation","summary":"Fictional SIEM row","severity":0}|extra
def pcap():
    # Minimal actual classic Ethernet IPv4 record, no payload, no traffic.
    src=ipaddress.ip_address(SRC).packed;dst=ipaddress.ip_address(DST).packed
    eth=b"\x00"*12+struct.pack("!H",0x0800)
    ipv4=struct.pack("!BBHHHBBH4s4s",0x45,0,20,1,0,64,6,0,src,dst)
    frame=eth+ipv4
    pkt=struct.pack("<IIII",1766664002,123456,len(frame),len(frame))+frame
    return struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,65535,1)+pkt,pkt

class CoreQA(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="project-x-qa-")
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/"workspace.sqlite"
        self.w=Workspace(self.path)
    def add(self,fmt,raw,site="site-a",name=None):
        return self.w.ingest(site,fmt,name or fmt+".jsonl",raw)
    def search(self,kind="all",value="",site="site-a",**kw):
        return self.w.search(site,kind,value,START,END,**kw)
    def event(self):return self.search()["events"][0]
    def test_all_five_supported_formats_and_exact_source_references(self):
        rawp,pkt=pcap()
        fixtures=[("zeek",lines(zeek()),"connection"),("suricata",lines(eve()),"alert"),
                  ("windows",lines(windows()),"signal"),("siem",lines(siem()),"observation"),("pcap",rawp,"connection")]
        expected={}
        for fmt,raw,kind in fixtures:
            r=self.add(fmt,raw)
            self.assertEqual((r["accepted"],r["rejected"],r["digest"]),(1,0,sha(raw)))
            expected[r["id"]]=(raw,pkt if fmt=="pcap" else raw,kind)
        result=self.search()
        self.assertEqual(result["total"],5)
        self.assertEqual(result["searched_imports"],5)
        for e in result["events"]:
            raw,record,kind=expected[e["import_id"]];s=self.w.source(e["id"])
            content=base64.b64decode(s["content"]) if s["encoding"]=="base64" else s["content"].encode()
            self.assertEqual(e["kind"],kind)
            self.assertEqual(s["artifact_digest"],sha(raw));self.assertEqual(s["record_digest"],sha(record))
            self.assertEqual(content,record);self.assertTrue(s["verified"])
    def test_partial_bad_utf8_blank_and_invalid_json_counts(self):
        good=lines(zeek()).replace(b"\n",b"\r\n")
        raw=b"not-json\n\xff\n\n"+good
        r=self.add("zeek",raw)
        self.assertEqual((r["accepted"],r["rejected"]),(1,3))
        e=self.event();self.assertEqual(e["line"],4)
        s=self.w.source(e["id"]);self.assertEqual(s["content"].encode(),good);self.assertEqual(s["offset"],len(raw)-len(good))
        self.assertEqual(self.search()["rejected_records"],3)
    def test_invalid_import_rolls_back_completely(self):
        for fmt,data,site in [("zeek",b"","site-a"),("invalid",lines(zeek()),"site-a"),("zeek",b"not-json","site-a"),
          ("zeek",lines(zeek()),"../bad"),("pcap",b"\x00"*24,"site-a"),("pcap",pcap()[0][:-3],"site-a"),
          ("windows",lines({"System":{"EventID":"x"}}),"site-a"),("siem",lines(siem(severity=4)),"site-a")]:
            with self.subTest(fmt=fmt,site=site):
                with self.assertRaises(InputError):self.add(fmt,data,site)
        self.assertEqual(self.w.overview()["counts"]["events"],0)
        self.assertEqual(self.w.overview()["imports"],[])
    def test_file_limits(self):
        with self.assertRaises(InputError):self.add("zeek",b"x"*(MAX_BYTES+1))
        with self.assertRaises(InputError):self.add("zeek",b"\n"*(MAX_ROWS+1))
        self.assertEqual(self.w.overview()["counts"]["events"],0)
    def test_dedup_is_scoped_and_normalization_is_stable(self):
        raw=lines(zeek())
        a=self.add("zeek",raw);b=self.add("zeek",raw,name="different.jsonl")
        self.assertFalse(a["duplicate"]);self.assertTrue(b["duplicate"]);self.assertEqual(a["id"],b["id"])
        c=self.add("zeek",raw,site="site-b");self.assertNotEqual(a["id"],c["id"])
        self.assertEqual(self.search(site="site-a")["total"],1);self.assertEqual(self.search(site="site-b")["total"],1)
    def test_exact_search_site_window_pagination_and_case_normalization(self):
        a=zeek(query="Portal.Example.Test.")
        b=zeek(ts=1766664002,query="portal.example.test.invalid")
        c=zeek(ts=1766665000,query="portal.example.test")
        self.add("zeek",lines(a,b,c));self.add("zeek",lines(a),site="site-b")
        found=self.search("domain","PORTAL.EXAMPLE.TEST.")
        self.assertEqual(found["total"],1);self.assertFalse(found["coverage_complete"])
        self.assertEqual(self.search("domain","example.test")["total"],0)
        self.assertEqual(self.search("ip",SRC)["total"],2)
        full=self.search("all")["events"]
        self.assertEqual(self.search(limit=1)["events"]+self.search(limit=1,offset=1)["events"],full)
        self.assertEqual(self.search(offset=2)["events"],[])
        self.assertEqual(self.search(site="site-unknown")["total"],0)
        for params in [("ip","not-an-ip"),("unknown","x"),("domain","*.example.test")]:
            with self.assertRaises(InputError):self.search(*params)
        for kw in [{"offset":-1},{"limit":101},{"limit":0}]:
            with self.assertRaises(InputError):self.search(**kw)
    def test_windows_nonsecurity_channel_does_not_fabricate_signal(self):
        other=windows();other["System"]["Channel"]="Application"
        self.add("windows",lines(windows(),other))
        self.assertEqual(self.search("signals")["total"],1)
    def test_case_evidence_disposition_task_retest_and_audit_restart(self):
        self.add("suricata",lines(eve()));self.add("zeek",lines(zeek()))
        self.add("siem",lines(siem()),site="site-b")
        anchor=next(e for e in self.search()["events"] if e["kind"]=="alert")["id"]
        evidence=next(e for e in self.search()["events"] if e["kind"]=="connection")["id"]
        other=self.search(site="site-b")["events"][0]["id"]
        d=self.w.case(anchor,"Fictional investigation");cid=d["case"]["id"]
        with self.assertRaises(InputError):self.w.add_evidence(cid,other)
        d=self.w.add_evidence(cid,evidence);self.assertEqual(len(d["evidence"]),2)
        d2=self.w.add_evidence(cid,evidence);self.assertEqual(d,d2)
        with self.assertRaises(InputError):self.w.disposition(cid,"benign","")
        d=self.w.disposition(cid,"investigate","Needs human verification")
        self.assertEqual(d["case"]["status"],"investigate")
        d=self.w.task(cid,"Verify authorized service","Fixture responder")
        tid=d["tasks"][0]["id"];self.assertEqual(d["tasks"][0]["status"],"open")
        with self.assertRaises(InputError):self.w.verify_task(cid,tid,"")
        d=self.w.verify_task(cid,tid,"Fictional retest recorded")
        with self.assertRaises(InputError):self.w.verify_task(cid,tid,"duplicate retest")
        self.assertEqual(d["tasks"][0]["status"],"reviewed")
        self.assertEqual([x["action"] for x in d["audit"]],["created","evidence added","human disposition","task assigned","human retest recorded"])
        fresh=Workspace(self.path);self.assertEqual(fresh.detail(cid),d)
        report=fresh.report(cid);self.assertEqual(report["sha256"],sha(canon(report["report"]).encode()))
        self.assertEqual(len(report["report"]["evidence_references"]),2)
        self.assertTrue(all(x["verified"] for x in report["report"]["evidence_references"]))
        assistant=fresh.assist(cid);self.assertEqual(len(assistant["findings"]),2)
        self.assertIn("not an LLM",assistant["mode"])
        self.assertIn("No inference",assistant["limitations"])
    def test_duplicate_json_fields_and_nonfinite_literals_rejected(self):
        good=lines(zeek())
        duplicate=good.rstrip(b"\n")[:-1]+b',"id.orig_h":"198.51.100.55"}\n'
        bad_number=good.rstrip(b"\n")[:-1]+b',"extra":NaN}\n'
        result=self.add("zeek",good+duplicate+bad_number)
        self.assertEqual((result["accepted"],result["rejected"]),(1,2))
        self.assertEqual(self.search("ip","198.51.100.55")["total"],0)

    def test_related_exact_scope_window_entity_and_human_attachment(self):
        self.add("suricata",lines(eve()))
        self.add("zeek",lines(zeek(query="context.example.test")))
        self.add("siem",lines(siem(timestamp="2025-12-25T12:04:00Z",src_ip="192.0.2.99",dst_ip="192.0.2.98",domain="context.example.test",summary="Second pivot context"),
                              siem(timestamp="2025-12-25T12:20:00Z",summary="Outside window"),
                              siem(src_ip="192.0.2.1",dst_ip="192.0.2.2",summary="Unrelated context")))
        self.add("zeek",lines(zeek()),site="site-b")
        alert=next(e for e in self.search()["events"] if e["kind"]=="alert")
        cid=self.w.case(alert["id"],"Fictional related context")["case"]["id"]
        first=self.w.related(cid,minutes=5)
        self.assertEqual(len(first["recommendations"]),1)
        linked=first["recommendations"][0]["event"]
        self.assertEqual(linked["site"],"site-a")
        self.assertEqual({x["value"] for x in first["recommendations"][0]["matched_entities"]},{SRC,DST})
        self.assertEqual(len(self.w.detail(cid)["evidence"]),1) # recommendation must not auto-attach
        self.w.add_evidence(cid,linked["id"])
        second=self.w.related(cid,minutes=5)
        self.assertEqual(len(second["recommendations"]),1)
        self.assertEqual(second["recommendations"][0]["event"]["summary"],"Second pivot context")
        self.assertEqual(second["recommendations"][0]["matched_entities"],[{"kind":"domain","value":"context.example.test"}])
        self.assertIn("No causal link",second["notice"])
        with self.assertRaises(InputError):self.w.related(cid,minutes=0)
        with self.assertRaises(InputError):self.w.related(cid,limit=51)

    def test_tampered_indexed_observation_and_artifact_metadata_detected(self):
        r=self.add("zeek",lines(zeek()));e=self.event()
        with closing(sqlite3.connect(self.path)) as c, c:c.execute("UPDATE events SET summary=? WHERE id=?",("Altered fixture projection",e["id"]))
        with self.assertRaises(InputError):self.search()
        with closing(sqlite3.connect(self.path)) as c, c:c.execute("UPDATE events SET summary=? WHERE id=?",(e["summary"],e["id"]))
        self.assertEqual(self.search()["total"],1)
        with closing(sqlite3.connect(self.path)) as c, c:c.execute("UPDATE imports SET name=? WHERE id=?",("wrong-source-name",r["id"]))
        with self.assertRaises(InputError):self.w.source(e["id"])
        with self.assertRaises(InputError):self.add("zeek",lines(zeek()))

    def test_raw_artifact_tamper_rejected_before_case_export(self):
        r=self.add("zeek",lines(zeek()));e=self.event()
        cid=self.w.case(e["id"],"Fictional case")["case"]["id"]
        with closing(sqlite3.connect(self.path)) as c, c:c.execute("UPDATE imports SET raw=? WHERE id=?",(b"changed fictional bytes",r["id"]))
        for call in (lambda:self.w.source(e["id"]),lambda:self.w.assist(cid),lambda:self.w.report(cid)):
            with self.assertRaises(InputError):call()
    def test_normalized_observation_tamper_not_verified(self):
        self.add("zeek",lines(zeek()));e=self.event()
        cid=self.w.case(e["id"],"Fictional case")["case"]["id"]
        # Original source bytes and reference digests unchanged. Alter only a
        # normalized field in the disposable DB, mimicking accidental corruption.
        with closing(sqlite3.connect(self.path)) as c, c:c.execute("UPDATE events SET summary=? WHERE id=?",("False normalized observation",e["id"]))
        for label,call in (("source",lambda:self.w.source(e["id"])),("assistant",lambda:self.w.assist(cid)),("report",lambda:self.w.report(cid))):
            with self.subTest(label=label):
                with self.assertRaises(InputError):call()

class HTTPQA(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="project-x-httpqa-");self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/"workspace.sqlite"
        self.httpd,self.url=server(Workspace(self.path),0)
        self.port=self.httpd.server_port;self.host=f"127.0.0.1:{self.port}";self.origin="http://"+self.host
        self.thread=threading.Thread(target=self.httpd.serve_forever,daemon=True);self.thread.start()
        self.addCleanup(self.stop)
    def stop(self):
        self.httpd.shutdown();self.httpd.server_close();self.thread.join(timeout=3)
    def request(self,method,path,body=None,headers=None):
        conn=http.client.HTTPConnection("127.0.0.1",self.port,timeout=3)
        try:
            conn.request(method,path,body=body,headers=headers or {})
            r=conn.getresponse();return r.status,{k.lower():v for k,v in r.getheaders()},r.read()
        finally:conn.close()
    def login(self):
        u=urlsplit(self.url);status,h,_=self.request("GET",u.path+"?"+u.query)
        self.assertEqual(status,303);self.assertEqual(h["location"],"/")
        self.assertIn("HttpOnly",h["set-cookie"]);self.assertIn("SameSite=Strict",h["set-cookie"])
        cookie=h["set-cookie"].split(";",1)[0]
        return {"Cookie":cookie}
    def obj(self,method,path,body=None,h=None,expected=200):
        headers=dict(h or {})
        if body is not None:
            headers|={"Origin":self.origin,"Content-Type":"application/json"};body=canon(body).encode()
        code,h,raw=self.request(method,path,body,headers)
        self.assertEqual(code,expected,(path,raw[:200]))
        return json.loads(raw)
    def test_loopback_session_and_browser_security_headers(self):
        self.assertEqual(self.httpd.server_address[0],"127.0.0.1")
        self.assertEqual(self.request("GET","/api/overview")[0],401)
        self.assertEqual(self.request("GET","/session?token=not-valid")[0],401)
        h=self.login()
        self.assertEqual(self.request("GET","/api/overview",headers=h|{"Host":"example.invalid"})[0],403)
        code,rh,raw=self.request("GET","/api/overview",headers=h)
        self.assertEqual(code,200)
        self.assertEqual(rh["cache-control"],"no-store")
        self.assertEqual(rh["x-content-type-options"],"nosniff")
        self.assertIn("frame-ancestors 'none'",rh["content-security-policy"])
        self.assertEqual(rh["referrer-policy"],"no-referrer")
        self.assertEqual(self.request("GET","/unavailable",headers=h)[0],404)
        self.assertEqual(self.request("PUT","/api/overview",headers=h)[0],405)
    def test_real_http_workflow_and_cross_origin_rejection(self):
        h=self.login()
        payload={"site":"site-a","format":"suricata","name":"fixture.jsonl","base64":base64.b64encode(lines(eve())).decode()}
        body=canon(payload).encode()
        self.assertEqual(self.request("POST","/api/import",body,h|{"Origin":"https://example.invalid","Content-Type":"application/json"})[0],403)
        self.assertEqual(self.request("POST","/api/import",body,h|{"Content-Type":"application/json"})[0],403)
        self.assertEqual(self.obj("GET","/api/overview",h=h)["counts"]["events"],0)
        self.obj("POST","/api/import",payload,h)
        self.obj("POST","/api/import",payload|{"base64":"invalid!"},h,expected=400)
        q=urlencode({"site":"site-a","kind":"signals","value":"","start":START,"end":END})
        events=self.obj("GET","/api/search?"+q,h=h)["events"]
        self.assertEqual(len(events),1);e=events[0]
        raw=self.obj("GET","/api/source?id="+e["id"],h=h)
        self.assertEqual(raw["record_digest"],sha(lines(eve())))
        d=self.obj("POST","/api/case",{"anchor":e["id"],"title":"Fictional HTTP case"},h)
        cid=d["case"]["id"]
        related_payload={"site":"site-a","format":"zeek","name":"related.jsonl","base64":base64.b64encode(lines(zeek())).decode()}
        self.obj("POST","/api/import",related_payload,h)
        self.obj("POST","/api/import",related_payload|{"site":"site-b"},h)
        q2=urlencode({"id":cid,"minutes":5,"limit":20})
        related=self.obj("GET","/api/related?"+q2,h=h)["recommendations"]
        self.assertEqual(len(related),1)
        self.assertEqual(related[0]["event"]["site"],"site-a")
        self.assertEqual(len(self.obj("GET","/api/case?id="+cid,h=h)["evidence"]),1)
        self.obj("POST","/api/evidence",{"case_id":cid,"event_id":related[0]["event"]["id"]},h)
        self.obj("GET","/api/related?id="+cid+"&minutes=0",h=h,expected=400)
        self.obj("POST","/api/disposition",{"case_id":cid,"status":"investigate","rationale":"Fictional decision"},h)
        d=self.obj("POST","/api/task",{"case_id":cid,"title":"Verify","owner":"Fixture"},h)
        tid=d["tasks"][0]["id"]
        self.obj("POST","/api/retest",{"case_id":cid,"task_id":tid,"verification":"Fictional follow-up"},h)
        result=self.obj("GET","/api/report?id="+cid,h=h)
        self.assertEqual(result["sha256"],sha(canon(result["report"]).encode()))
        self.assertEqual(result["report"]["case"]["status"],"investigate")
        self.assertEqual(result["report"]["tasks"][0]["status"],"reviewed")
        self.assertEqual(len(result["report"]["evidence_references"]),2)

if __name__=="__main__":unittest.main(verbosity=2)
