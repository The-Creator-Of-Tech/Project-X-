"""Known-outcome analyst replay, independent raw evidence oracle (fictional data)."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from core import Workspace, canon

def encode(rows):
    return b"".join(json.dumps(x,sort_keys=True).encode()+b"\n" for x in rows)

class AnalystOutcome(unittest.TestCase):
    def test_cross_source_scope_and_reproducible_handoff(self):
        t="2026-01-01T12:00:00Z"
        needle="192.0.2.17"
        site="fictional-office"
        # Records intentionally do not prove compromise; this is a human-reviewed case.
        s=[{"timestamp":t,"event_type":"alert","src_ip":needle,"dest_ip":"198.51.100.4","alert":{"signature":"Fictional suspicious connection","severity":2}}]
        w=[{"TimeCreated":t,"EventID":4625,"Channel":"Security","Computer":"workstation-7","EventData":{"IpAddress":needle,"TargetUserName":"fictional-user"}}]
        z=[{"ts":1767268800,"id.orig_h":needle,"id.resp_h":"198.51.100.4"}]
        n=[{"timestamp":t,"src_ip":"192.0.2.170","dst_ip":"198.51.100.4","kind":"observation","summary":"Prefix decoy"},
           {"timestamp":"2026-01-01T13:00:00Z","src_ip":needle,"kind":"observation","summary":"Time decoy"}]
        files=[("suricata",s),("windows",w),("zeek",z),("siem",n)]
        # Independent expected raw reference for exactly three in-window sources.
        expected={(hashlib.sha256(encode(rows)).hexdigest(),hashlib.sha256(encode(rows)).hexdigest()) for _,rows in files[:3]}
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/"workspace.db"; ws=Workspace(path)
            for fmt,rows in files:ws.ingest(site,fmt,fmt+".jsonl",encode(rows))
            ws.ingest("fictional-other","suricata","other.jsonl",encode(s))
            result=ws.search(site,"ip",needle,"2026-01-01T11:59:00Z","2026-01-01T12:01:00Z")
            self.assertEqual(result["total"],3)
            self.assertFalse(result["coverage_complete"])
            refs=[ws.source(e["id"]) for e in result["events"]]
            self.assertEqual({(r["artifact_digest"],r["record_digest"]) for r in refs},expected)
            self.assertEqual({r["verified"] for r in refs},{True})
            anchor=next(e["id"] for e in result["events"] if e["kind"]=="alert")
            cid=ws.case(anchor,"Fictional suspicious connection review")["case"]["id"]
            for event in result["events"]:ws.add_evidence(cid,event["id"])
            ws.disposition(cid,"inconclusive","Shared IP and time are observed; not proof of compromise.")
            task=ws.task(cid,"Review authorized endpoint logs","fictional-analyst")["tasks"][0]
            ws.verify_task(cid,task["id"],"Training retest: no additional verified evidence; escalate for human review.")
            # New instance simulates closed/reopened workspace on local filesystem.
            reopened=Workspace(path);d=reopened.detail(cid)
            self.assertEqual(d["case"]["status"],"inconclusive")
            self.assertEqual(d["tasks"][0]["status"],"reviewed")
            self.assertEqual(len(d["evidence"]),3)
            r=reopened.report(cid)
            self.assertEqual(r["sha256"],hashlib.sha256(canon(r["report"]).encode()).hexdigest())
            self.assertEqual({(x["artifact_digest"],x["record_digest"]) for x in r["report"]["evidence_references"]},expected)
            self.assertEqual(reopened.assist(cid)["mode"],"deterministic evidence assistant (not an LLM)")

if __name__=="__main__": unittest.main()
