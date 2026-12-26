"""Project X: local, evidence-first incident investigation. No network lookups."""
import base64, datetime as dt, hashlib, ipaddress, io, json, math, os, re, sqlite3, struct, uuid
from collections import defaultdict
from contextlib import contextmanager
from pathlib import Path

MAX_BYTES=8*1024*1024
MAX_ROWS=20000
MAX_ARCHIVE=256*1024*1024
MAX_IMPORTS=128
MAX_FIELD=512
MAX_CASE_EVIDENCE=100
MAX_CASE_TASKS=100
MAX_CASE_AUDIT=2000
EVENT_FIELDS=("time","src","dst","domain","host","user","kind","summary","severity")
SEARCH_FIELDS=("site","time","src","dst","domain","host","user","kind")
LOCATION_FIELDS=("id","import_id","site","line","offset","length","digest")
ARTIFACT_FIELDS=("id","site","format","name","digest","accepted","rejected","created")
RETENTION="Raw artifacts remain until an operator removes the private workspace and any backups. No expiry is enforced. Close the service before backing up or deleting the workspace; restrict access and follow your organization's approved retention schedule."
RELATED_NOTICE="Deterministic exact shared entities in retained observations near the case anchor. Coincidence, shared infrastructure, clock errors and incomplete logs are possible. No causal link, compromise verdict or completeness claim. Attach only after analyst review."
FORMATS={"zeek","suricata","windows","siem","pcap"}
UTC=dt.timezone.utc

class InputError(ValueError): pass
def sha(data): return hashlib.sha256(data).hexdigest()
def canon(value): return json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False)
def now(): return dt.datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00","Z")
def timestamp(v):
    try:
        if type(v) in (float,int): d=dt.datetime.fromtimestamp(v,UTC)
        else:
            if not isinstance(v,str) or len(v)>64: raise ValueError
            d=dt.datetime.fromisoformat(v.replace("Z","+00:00"))
            if d.tzinfo is None: raise ValueError
        return d.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00","Z")
    except (ValueError,TypeError,OverflowError,OSError): raise InputError("Timestamp must include timezone or be epoch seconds")
def text(v,limit=MAX_FIELD):
    if not isinstance(v,str): return ""
    # Reject NUL, C0 and DEL control bytes, as well as unpaired escaped UTF-16 surrogates.
    if any(ord(ch)<32 and ch not in "\r\n\t" or ord(ch)==127 or 0xD800<=ord(ch)<=0xDFFF for ch in v): return ""
    return v[:limit]
def entity_text(v,limit=128):
    # Exact matching must never conflate two different overlong identifiers.
    return text(v,limit) if isinstance(v,str) and 0<len(v)<=limit and v.strip() and not any(ord(ch)<32 for ch in v) else ""
def strict_json(v):
    def object_pairs(pairs):
        out={}
        for k,item in pairs:
            if k in out: raise InputError("Duplicate JSON field")
            out[k]=item
        return out
    def nonfinite(_): raise InputError("Non-finite JSON literal")
    def finite(s):
        f=float(s)
        if not math.isfinite(f): raise InputError("Non-finite JSON number")
        return f
    return json.loads(v,object_pairs_hook=object_pairs,parse_constant=nonfinite,parse_float=finite)
def bounded_int(value,lo,hi,label):
    if type(value) is not int or not lo<=value<=hi: raise InputError("Invalid "+label)
    return value
def artifact_metadata_digest(row): return sha(canon({k:row[k] for k in ARTIFACT_FIELDS}).encode())
def projection_digest(row): return sha(canon({k:row[k] for k in LOCATION_FIELDS+EVENT_FIELDS}).encode())
def entities(row):
    values={("ip",row["src"]),("ip",row["dst"])}|{(k,row[k]) for k in ("domain","host","user")}
    return {item for item in values if item[1]}
def ip(v):
    try: return str(ipaddress.ip_address(v)) if isinstance(v,str) and "%" not in v else ""
    except ValueError: return ""
def domain(v):
    if not isinstance(v,str): return ""
    v=v.lower()
    if v.endswith("."): v=v[:-1]
    if len(v)>253 or any(not re.fullmatch(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?", label) for label in v.split(".")): return ""
    return v
def ident(v):
    if not isinstance(v,str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}",v): raise InputError("Use a short alphanumeric identifier")
    return v
def dictval(x): return x if isinstance(x,dict) else {}
def normalize(row,fmt):
    if not isinstance(row,dict): raise InputError("Object required")
    e={"src":"","dst":"","domain":"","host":"","user":"","kind":"observation","summary":"","severity":0}
    if fmt=="zeek":
        e.update(time=timestamp(row.get("ts")),src=ip(row.get("id.orig_h")),dst=ip(row.get("id.resp_h")),
                 domain=domain(row.get("query")),kind="dns" if "query" in row else "connection",
                 summary=text(row.get("query")) or "Zeek connection")
        if not e["src"] and not e["dst"]: raise InputError("Unsupported Zeek record")
    elif fmt=="suricata":
        kind=text(row.get("event_type"),40)
        if kind not in ("alert","flow","dns","http","tls"): raise InputError("Unsupported EVE event")
        a=dictval(row.get("alert")); dns=dictval(row.get("dns"))
        e.update(time=timestamp(row.get("timestamp")),src=ip(row.get("src_ip")),dst=ip(row.get("dest_ip")),
                 domain=domain(dns.get("rrname")),kind=kind,summary=text(a.get("signature")) or "Suricata "+kind,
                 severity={1:3,2:2,3:1}.get(a.get("severity"),0) if type(a.get("severity")) is int else 0)
    elif fmt=="windows":
        system=dictval(row.get("System")); data=dictval(row.get("EventData"))
        eid=row.get("EventID",system.get("EventID")); eid=str(dictval(eid).get("Value",eid))
        if not re.fullmatch(r"[0-9]{1,6}",eid): raise InputError("Missing numeric Windows EventID")
        time=row.get("TimeCreated",system.get("TimeCreated"))
        if isinstance(time,dict): time=time.get("SystemTime")
        e.update(time=timestamp(time),src=ip(data.get("IpAddress") or data.get("SourceIp")),dst=ip(data.get("DestinationIp")),
                 host=entity_text(row.get("Computer",system.get("Computer"))),user=entity_text(data.get("TargetUserName") or data.get("User")),
                 kind="observation",summary="Windows event "+eid)
        # Only documented Security channel events, not matching IDs in other providers.
        channel=row.get("Channel",system.get("Channel"))
        if channel=="Security" and eid=="4625": e.update(kind="signal",summary="Windows Security: failed logon",severity=1)
    elif fmt=="siem":
        kind=row.get("kind","observation")
        if kind not in ("observation","connection","dns","alert","signal"): raise InputError("Unsupported kind")
        sev=row.get("severity",0)
        if type(sev) is not int or not 0<=sev<=3: raise InputError("Invalid severity")
        e.update(time=timestamp(row.get("timestamp")),src=ip(row.get("src_ip")),dst=ip(row.get("dst_ip")),domain=domain(row.get("domain")),
                 host=entity_text(row.get("host")),user=entity_text(row.get("user")),kind=kind,summary=text(row.get("summary")) or "Imported SIEM observation",severity=sev)
    return e
def records(raw,fmt):
    if fmt!="pcap":
        pos=0
        for n,line in enumerate(io.BytesIO(raw),1):
            start=pos;pos+=len(line)
            if n>MAX_ROWS: raise InputError("Too many records")
            try:
                if len(line)>256*1024: raise InputError("Oversize line")
                if not line.strip(): raise InputError("Blank line")
                item=strict_json(line.decode("utf-8"))
                e=normalize(item,fmt)
            except (ValueError,TypeError,UnicodeError,RecursionError,OverflowError): e=None
            yield n,start,line,e
        return
    # Classic Ethernet pcap only. No packet payload interpretation or external execution.
    if len(raw)<24: raise InputError("Truncated pcap header")
    magic=raw[:4]; options={b'\xd4\xc3\xb2\xa1':("<",1e6),b'\xa1\xb2\xc3\xd4':(">",1e6),b'\x4d\x3c\xb2\xa1':("<",1e9),b'\xa1\xb2\x3c\x4d':(">",1e9)}
    if magic not in options: raise InputError("Only classic PCAP supported, not PCAPNG")
    endian,unit=options[magic]; major,minor,_,_,snap,link=struct.unpack_from(endian+"HHIIII",raw,4)
    if (major,minor)!=(2,4) or link!=1 or not 1<=snap<=MAX_BYTES: raise InputError("Only Ethernet PCAP 2.4 supported")
    pos=24;n=0
    while pos<len(raw):
        n+=1
        if n>MAX_ROWS or len(raw)-pos<16: raise InputError("Invalid packet count or truncated record")
        sec,frac,size,original=struct.unpack_from(endian+"IIII",raw,pos)
        end=pos+16+size
        if size>snap or size>original or end>len(raw) or frac>=unit: raise InputError("Invalid capture length or timestamp")
        record=raw[pos:end];frame=record[16:]; e=None
        try:
            eth=struct.unpack_from("!H",frame,12)[0]; off=14
            if eth in (0x8100,0x88a8): eth=struct.unpack_from("!H",frame,16)[0];off=18
            if eth==0x0800 and len(frame)>=off+20 and frame[off]>>4==4 and 20<=((frame[off]&15)*4)<=min(len(frame)-off,struct.unpack_from("!H",frame,off+2)[0]):
                src=str(ipaddress.ip_address(frame[off+12:off+16])); dst=str(ipaddress.ip_address(frame[off+16:off+20]))
            elif eth==0x86dd and frame[off]>>4==6 and len(frame)>=off+40:
                src=str(ipaddress.ip_address(frame[off+8:off+24]));dst=str(ipaddress.ip_address(frame[off+24:off+40]))
            else: raise ValueError
            e=dict(time=timestamp(sec+frac/unit),src=src,dst=dst,domain="",host="",user="",kind="connection",summary="Captured Ethernet IP packet",severity=0)
        except (ValueError,IndexError,struct.error): pass
        yield n,pos,record,e
        pos=end

class Workspace:
    def __init__(self,path):
        self.path=Path(path)
        if self.path.is_symlink(): raise InputError("Workspace path must not be a symbolic link")
        self.path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        # SQLite derives WAL/SHM permissions from the main database. Precreate the file
        # before opening SQLite, rather than relying on the caller's process umask.
        try:
            fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        except FileExistsError:
            pass # Never unexpectedly chmod an existing workspace.
        else:
            os.close(fd)
        with self.db() as c:
            c.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS imports(id TEXT PRIMARY KEY, site TEXT NOT NULL, format TEXT NOT NULL, name TEXT NOT NULL, digest TEXT NOT NULL, raw BLOB NOT NULL, accepted INTEGER NOT NULL, rejected INTEGER NOT NULL, created TEXT NOT NULL, UNIQUE(site,format,digest));
            CREATE TABLE IF NOT EXISTS import_integrity(import_id TEXT PRIMARY KEY REFERENCES imports(id),metadata_digest TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, import_id TEXT NOT NULL REFERENCES imports(id), site TEXT NOT NULL, time TEXT NOT NULL, src TEXT NOT NULL,dst TEXT NOT NULL,domain TEXT NOT NULL,host TEXT NOT NULL,user TEXT NOT NULL,kind TEXT NOT NULL,summary TEXT NOT NULL,severity INTEGER NOT NULL,line INTEGER NOT NULL,offset INTEGER NOT NULL,length INTEGER NOT NULL,digest TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS event_integrity(event_id TEXT PRIMARY KEY REFERENCES events(id),projection_digest TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS event_query(event_id TEXT PRIMARY KEY REFERENCES events(id),site TEXT NOT NULL,time TEXT NOT NULL,src TEXT NOT NULL,dst TEXT NOT NULL,domain TEXT NOT NULL,host TEXT NOT NULL,user TEXT NOT NULL,kind TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS query_time ON event_query(site,time);
            CREATE INDEX IF NOT EXISTS query_src ON event_query(site,src,time);
            CREATE INDEX IF NOT EXISTS query_dst ON event_query(site,dst,time);
            CREATE INDEX IF NOT EXISTS query_domain ON event_query(site,domain,time);
            CREATE INDEX IF NOT EXISTS query_host ON event_query(site,host,time);
            CREATE INDEX IF NOT EXISTS query_user ON event_query(site,user,time);
            CREATE INDEX IF NOT EXISTS event_time ON events(site,time);
            CREATE INDEX IF NOT EXISTS event_src ON events(site,src,time);
            CREATE INDEX IF NOT EXISTS event_dst ON events(site,dst,time);
            CREATE INDEX IF NOT EXISTS event_domain ON events(site,domain,time);
            CREATE INDEX IF NOT EXISTS event_host ON events(site,host,time);
            CREATE INDEX IF NOT EXISTS event_user ON events(site,user,time);
            CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY,site TEXT NOT NULL,title TEXT NOT NULL,anchor TEXT NOT NULL REFERENCES events(id),created TEXT NOT NULL,status TEXT NOT NULL,rationale TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS evidence(case_id TEXT NOT NULL REFERENCES cases(id),event_id TEXT NOT NULL REFERENCES events(id),PRIMARY KEY(case_id,event_id));
            CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY,case_id TEXT NOT NULL REFERENCES cases(id),title TEXT NOT NULL,owner TEXT NOT NULL,status TEXT NOT NULL,verification TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,case_id TEXT NOT NULL,action TEXT NOT NULL,detail TEXT NOT NULL,time TEXT NOT NULL);
            """)
    @contextmanager
    def db(self):
        c=sqlite3.connect(self.path,timeout=4);c.row_factory=sqlite3.Row;c.execute("PRAGMA foreign_keys=ON")
        try:
            with c: yield c
        finally:c.close()
    @contextmanager
    def snapshot(self,c=None):
        if c is not None:
            yield c
        else:
            with self.db() as conn:
                conn.execute("BEGIN")
                yield conn
    def ingest(self,site,fmt,name,raw):
        site=ident(site)
        if not isinstance(fmt,str) or fmt not in FORMATS or not isinstance(name,str) or not 1<=len(name)<=255 or not text(name,255).strip() or any(ord(ch)<32 for ch in name) or not isinstance(raw,bytes) or not 1<=len(raw)<=MAX_BYTES: raise InputError("Invalid file or format (8 MiB maximum)")
        digest=sha(raw); aid=uuid.uuid4().hex; accepted=[];rejected=0
        for n,off,line,e in records(raw,fmt):
            if e is None: rejected+=1;continue
            accepted.append((uuid.uuid4().hex,aid,site,*[e[k] for k in EVENT_FIELDS],n,off,len(line),sha(line)))
        if not accepted: raise InputError("No supported records; nothing imported")
        with self.db() as c:
            c.execute("BEGIN IMMEDIATE")
            old=c.execute("SELECT * FROM imports WHERE site=? AND format=? AND digest=?",(site,fmt,digest)).fetchone()
            if old:
                self._check_artifact(c,old)
                if sha(old["raw"])!=digest: raise InputError("Artifact hash verification failed")
                return {**{k:old[k] for k in ("id","accepted","rejected")},"duplicate":True,"digest":digest}
            count,used=c.execute("SELECT count(*),coalesce(sum(length(raw)),0) FROM imports").fetchone()
            if count>=MAX_IMPORTS or used+len(raw)>MAX_ARCHIVE: raise InputError("Archive capacity reached")
            created=now()
            artifact=dict(id=aid,site=site,format=fmt,name=name,digest=digest,accepted=len(accepted),rejected=rejected,created=created)
            c.execute("INSERT INTO imports VALUES (?,?,?,?,?,?,?,?,?)",(aid,site,fmt,name,digest,raw,len(accepted),rejected,created))
            c.execute("INSERT INTO import_integrity VALUES (?,?)",(aid,artifact_metadata_digest(artifact)))
            c.executemany("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",accepted)
            columns=("id","import_id","site")+EVENT_FIELDS+("line","offset","length","digest")
            c.executemany("INSERT INTO event_integrity VALUES (?,?)",((record[0],projection_digest(dict(zip(columns,record)))) for record in accepted))
            positions=[columns.index(k) for k in SEARCH_FIELDS]
            c.executemany("INSERT INTO event_query VALUES (?,?,?,?,?,?,?,?,?)",
                          ((record[0],*(record[pos] for pos in positions)) for record in accepted))
        return dict(id=aid,accepted=len(accepted),rejected=rejected,digest=digest,duplicate=False)
    def overview(self):
        with self.snapshot() as c:
            return dict(retention=RETENTION,imports=[dict(r) for r in c.execute("SELECT id,site,format,name,digest,accepted,rejected,created FROM imports ORDER BY created DESC")],
                 counts=dict(c.execute("SELECT 'events',count(*) FROM events UNION ALL SELECT 'signals',count(*) FROM events WHERE kind IN ('alert','signal') UNION ALL SELECT 'cases',count(*) FROM cases UNION ALL SELECT 'tasks',count(*) FROM tasks WHERE status='open'").fetchall()),
                 cases=[dict(r) for r in c.execute("SELECT * FROM cases ORDER BY created DESC LIMIT 200")])
    def search(self,site,kind,value,start,end,offset=0,limit=50):
        site=ident(site);start,end=timestamp(start),timestamp(end)
        bounded_int(offset,0,100000,"offset");bounded_int(limit,1,100,"limit")
        if not start<=end: raise InputError("Invalid search bounds")
        columns={"ip":("src","dst"),"domain":("domain",),"host":("host",),"user":("user",),"signals":("kind",),"all":()}
        if not isinstance(kind,str) or kind not in columns: raise InputError("Unknown search type")
        if kind=="ip":value=ip(value)
        elif kind=="domain":value=domain(value)
        elif kind in ("host","user"):value=entity_text(value)
        clauses=["site=?","time>=?","time<=?"];args=[site,start,end]
        if kind=="signals":clauses.append("kind IN ('alert','signal')")
        elif kind!="all":
            if not value: raise InputError("Enter a valid exact entity")
            cols=columns[kind];clauses.append("("+" OR ".join(col+"=?" for col in cols)+")");args.extend([value]*len(cols))
        where=" AND ".join(clauses)
        with self.snapshot() as c:
            self._check_query_integrity(c,where,args)
            total=c.execute("SELECT count(*) FROM events WHERE "+where,args).fetchone()[0]
            rows=c.execute("SELECT * FROM events WHERE "+where+" ORDER BY time,id LIMIT ? OFFSET ?",(*args,limit,offset)).fetchall()
            self._verify_projection(c,rows)
            coverage=c.execute("SELECT count(*),coalesce(sum(rejected),0) FROM imports WHERE site=?",(site,)).fetchone()
        return dict(total=total,events=[dict(r) for r in rows],searched_imports=coverage[0],rejected_records=coverage[1],coverage_complete=False,notice="Retained observations only. No match does not establish absence or safety.")
    def _check_query_integrity(self,c,where,args):
        # Search the indexed projection and its separate ingest-time query keys both
        # ways: a row moved OUT of a predicate is otherwise invisible to hash checks.
        fields=re.compile(r"\b(?:"+"|".join(SEARCH_FIELDS)+r")\b")
        changed=" OR ".join(f"e.{k} IS NOT q.{k}" for k in SEARCH_FIELDS)
        for prefix,join in (("e","events e LEFT JOIN event_query q ON e.id=q.event_id"),
                            ("q","event_query q LEFT JOIN events e ON e.id=q.event_id")):
            qualified=fields.sub(lambda m:prefix+"."+m.group(0),where)
            if c.execute(f"SELECT 1 FROM {join} WHERE ({qualified}) AND ({changed}) LIMIT 1",args).fetchone():
                raise InputError("Search index integrity verification failed; possible altered or legacy projection")
    def _verify_projection(self,c,events):
        by_id={e["id"]:e for e in events}
        if not by_id: return
        hashes=dict(c.execute("SELECT event_id,projection_digest FROM event_integrity WHERE event_id IN ("+",".join("?" for _ in by_id)+")",tuple(by_id)))
        if any(hashes.get(eid)!=projection_digest(row) for eid,row in by_id.items()):
            raise InputError("Indexed normalized projection integrity verification failed")
    def _check_artifact(self,c,artifact):
        attestation=c.execute("SELECT metadata_digest FROM import_integrity WHERE import_id=?",(artifact["id"],)).fetchone()
        if attestation is None:
            raise InputError("Legacy artifact has no metadata attestation; reimport original logs into a new workspace")
        if attestation[0]!=artifact_metadata_digest(artifact) or artifact["format"] not in FORMATS:
            raise InputError("Artifact metadata integrity verification failed")
    def _verify_events(self,c,events,include_content=False):
        groups=defaultdict(list)
        for event in events: groups[event["import_id"]].append(event)
        result={}
        for aid, group in groups.items():
            artifact=c.execute("SELECT * FROM imports WHERE id=?",(aid,)).fetchone()
            if artifact is None: raise InputError("Evidence artifact is missing")
            self._check_artifact(c,artifact)
            raw=artifact["raw"]
            if not isinstance(raw,bytes) or len(raw)>MAX_BYTES or sha(raw)!=artifact["digest"]:
                raise InputError("Artifact hash verification failed")
            wanted=defaultdict(list)
            for e in group:
                if e["site"]!=artifact["site"] or type(e["line"]) is not int or not 1<=e["line"]<=MAX_ROWS:
                    raise InputError("Evidence source metadata integrity verification failed")
                wanted[e["line"]].append(e)
            accepted=rejected=0
            for n,off,line,normalized in records(raw,artifact["format"]):
                if normalized is None: rejected+=1
                else: accepted+=1
                for e in wanted.get(n,()):
                    if normalized is None or e["offset"]!=off or e["length"]!=len(line) or e["digest"]!=sha(line) or any(e[k]!=normalized[k] for k in EVENT_FIELDS):
                        raise InputError("Evidence record or normalized projection integrity verification failed")
                    proof=dict(event_id=e["id"],artifact_digest=artifact["digest"],record_digest=e["digest"],name=artifact["name"],line=n,offset=off,verified=True,
                               encoding="base64" if artifact["format"]=="pcap" else "utf8")
                    if include_content:
                        proof["content"]=base64.b64encode(line).decode() if artifact["format"]=="pcap" else line.decode("utf-8")
                    result[e["id"]]=proof
            if (accepted,rejected)!=(artifact["accepted"],artifact["rejected"]) or any(e["id"] not in result for e in group):
                raise InputError("Evidence record count or locator integrity verification failed")
        return result
    def source(self,event_id,c=None):
        event_id=ident(event_id)
        with self.snapshot(c) as conn:
            row=conn.execute("SELECT * FROM events WHERE id=?",(event_id,)).fetchone()
            if row is None: raise InputError("Unknown event")
            return self._verify_events(conn,[row],True)[event_id]
    def audit(self,c,case,action,detail):
        if c.execute("SELECT count(*) FROM audit WHERE case_id=?",(case,)).fetchone()[0]>=MAX_CASE_AUDIT: raise InputError("Case audit capacity reached")
        c.execute("INSERT INTO audit(case_id,action,detail,time) VALUES (?,?,?,?)",(case,action,detail,now()))
    def case(self,anchor,title):
        anchor=ident(anchor); title=text(title,200).strip()
        if not title: raise InputError("Title required")
        cid=uuid.uuid4().hex
        with self.db() as c:
            c.execute("BEGIN IMMEDIATE")
            r=c.execute("SELECT site FROM events WHERE id=?",(anchor,)).fetchone()
            if not r:raise InputError("Unknown event")
            self.source(anchor,c);c.execute("INSERT INTO cases VALUES (?,?,?,?,?,?,?)",(cid,r["site"],title,anchor,now(),"open",""))
            c.execute("INSERT INTO evidence VALUES (?,?)",(cid,anchor));self.audit(c,cid,"created",anchor)
        return self.detail(cid)
    def add_evidence(self,cid,eid):
        cid,eid=ident(cid),ident(eid)
        with self.db() as c:
            c.execute("BEGIN IMMEDIATE");r=c.execute("SELECT c.site=e.site FROM cases c,events e WHERE c.id=? AND e.id=?",(cid,eid)).fetchone()
            if not r or not r[0]:raise InputError("Case and evidence must be in same site")
            self.source(eid,c)
            present=c.execute("SELECT 1 FROM evidence WHERE case_id=? AND event_id=?",(cid,eid)).fetchone()
            if not present and c.execute("SELECT count(*) FROM evidence WHERE case_id=?",(cid,)).fetchone()[0]>=MAX_CASE_EVIDENCE: raise InputError("Case evidence capacity reached")
            if c.execute("INSERT OR IGNORE INTO evidence VALUES (?,?)",(cid,eid)).rowcount:self.audit(c,cid,"evidence added",eid)
        return self.detail(cid)
    def disposition(self,cid,status,rationale):
        cid=ident(cid)
        if status not in ("open","investigate","benign","confirmed","inconclusive") or not text(rationale,2000).strip():raise InputError("Valid status and rationale required")
        with self.db() as c:
            if not c.execute("UPDATE cases SET status=?,rationale=? WHERE id=?",(status,text(rationale,2000),cid)).rowcount:raise InputError("Unknown case")
            self.audit(c,cid,"human disposition",status+": "+text(rationale,2000))
        return self.detail(cid)
    def task(self,cid,title,owner):
        cid=ident(cid); title=text(title,200).strip();owner=text(owner,100).strip()
        if not title or not owner:raise InputError("Task and owner required")
        with self.db() as c:
            c.execute("BEGIN IMMEDIATE")
            if not c.execute("SELECT 1 FROM cases WHERE id=?",(cid,)).fetchone():raise InputError("Unknown case")
            if c.execute("SELECT count(*) FROM tasks WHERE case_id=?",(cid,)).fetchone()[0]>=MAX_CASE_TASKS: raise InputError("Case task capacity reached")
            tid=uuid.uuid4().hex;c.execute("INSERT INTO tasks VALUES (?,?,?,?,?,?)",(tid,cid,title,owner,"open",""));self.audit(c,cid,"task assigned",tid)
        return self.detail(cid)
    def verify_task(self,cid,tid,verification):
        cid,tid=ident(cid),ident(tid); verification=text(verification,2000).strip()
        if not verification:raise InputError("Document the retest result")
        with self.db() as c:
            if not c.execute("UPDATE tasks SET status='reviewed',verification=? WHERE id=? AND case_id=? AND status='open'",(verification,tid,cid)).rowcount:raise InputError("Unknown or already reviewed task")
            self.audit(c,cid,"human retest recorded",tid)
        return self.detail(cid)
    def detail(self,cid,c=None):
        cid=ident(cid)
        with self.snapshot(c) as conn:
            case=conn.execute("SELECT * FROM cases WHERE id=?",(cid,)).fetchone()
            if not case:raise InputError("Unknown case")
            events=[dict(r) for r in conn.execute("SELECT e.* FROM events e JOIN evidence x ON x.event_id=e.id WHERE x.case_id=? ORDER BY e.time,e.id",(cid,))]
            self._verify_projection(conn,events)
            if any(e["site"]!=case["site"] for e in events) or not any(e["id"]==case["anchor"] for e in events):
                raise InputError("Case and evidence scope integrity verification failed")
            return dict(case=dict(case),evidence=events,
                tasks=[dict(r) for r in conn.execute("SELECT * FROM tasks WHERE case_id=? ORDER BY id",(cid,))],
                audit=[dict(r) for r in conn.execute("SELECT action,detail,time FROM audit WHERE case_id=? ORDER BY id",(cid,))])
    def related(self,cid,minutes=15,limit=20):
        minutes=bounded_int(minutes,1,240,"related-event window (minutes)")
        limit=bounded_int(limit,1,50,"related-event result limit")
        with self.snapshot() as c:
            d=self.detail(cid,c);case=d["case"];eid=case["anchor"];site=case["site"]
            anchor=next(e for e in d["evidence"] if e["id"]==eid)
            anchor_time=dt.datetime.fromisoformat(anchor["time"].replace("Z","+00:00"))
            margin=dt.timedelta(minutes=minutes)
            low=timestamp(dt.datetime.min.replace(tzinfo=UTC).isoformat()) if anchor_time-dt.datetime.min.replace(tzinfo=UTC)<margin else timestamp((anchor_time-margin).isoformat())
            high=timestamp(dt.datetime.max.replace(tzinfo=UTC).isoformat()) if dt.datetime.max.replace(tzinfo=UTC)-anchor_time<margin else timestamp((anchor_time+margin).isoformat())
            # Anchor plus two closest attached observations, rather than an unbounded join.
            other=sorted((e for e in d["evidence"] if e["id"]!=eid and low<=e["time"]<=high),
                         key=lambda e:(abs((dt.datetime.fromisoformat(e["time"].replace("Z","+00:00"))-anchor_time).total_seconds()),e["id"]))
            pivot=[anchor,*other[:2]]
            self._verify_events(c,pivot)
            pivot_entities=set().union(*(entities(e) for e in pivot))
            linked={e["id"] for e in d["evidence"]}
            candidates={}; truncated=len(other)>2
            scan_size=min(MAX_CASE_EVIDENCE+limit+1,151)
            for kind,value in sorted(pivot_entities):
                for col in (("src","dst") if kind=="ip" else (kind,)):
                    # Select nearest candidates on each side of anchor using exact indexed values.
                    for start,end,direction in ((low,anchor["time"],"DESC"),(anchor["time"],high,"ASC")):
                        predicate=f"site=? AND {col}=? AND time>=? AND time<=?"
                        args=(site,value,start,end)
                        self._check_query_integrity(c,predicate,args)
                        query=f"SELECT * FROM events WHERE {predicate} ORDER BY time {direction},id {direction} LIMIT ?"
                        batch=c.execute(query,(*args,scan_size)).fetchall()
                        if len(batch)==scan_size:truncated=True
                        for event in batch:
                            if event["id"] not in linked:candidates[event["id"]]=dict(event)
            rec=[]
            for e in candidates.values():
                matched=sorted(entities(e)&pivot_entities)
                if not matched: continue
                delta=(dt.datetime.fromisoformat(e["time"].replace("Z","+00:00"))-anchor_time).total_seconds()
                rec.append(dict(event=e,matched_entities=[dict(kind=k,value=v) for k,v in matched],seconds_from_anchor=delta))
            rec.sort(key=lambda r:(abs(r["seconds_from_anchor"]),-len(r["matched_entities"]),r["event"]["time"],r["event"]["id"]))
            if len(rec)>limit: truncated=True
            rec=rec[:limit]
            self._verify_projection(c,[r["event"] for r in rec])
            counts=defaultdict(int)
            for r in rec:
                for ent in r["matched_entities"]:counts[(ent["kind"],ent["value"])]+=1
            return dict(case_id=case["id"],site=site,window_minutes=minutes,recommendations=rec,
                groups=[dict(kind=k,value=v,recommended_count=count) for (k,v),count in sorted(counts.items())],
                truncated=truncated,notice=RELATED_NOTICE)
    def assist(self,cid):
        with self.snapshot() as c:
            d=self.detail(cid,c);anchor=next(e for e in d["evidence"] if e["id"]==d["case"]["anchor"])
            refs=self._verify_events(c,d["evidence"])
            findings=[dict(statement="Imported "+e["kind"]+": "+e["summary"],evidence_id=e["id"],digest=refs[e["id"]]["record_digest"]) for e in d["evidence"]]
            return dict(mode="deterministic evidence assistant (not an LLM)",findings=findings,entities=[dict(kind=k,value=v) for k,v in sorted(entities(anchor))],
                next_checks=["Verify timestamps, sensor/site scope and raw evidence.","Review case related observations for exact entities within the time window.","Record analyst disposition and verification rationale. No automatic claim of compromise."],
                limitations="No inference that shared IPs or adjacent events prove causation.")
    def report(self,cid):
        with self.snapshot() as c:
            d=self.detail(cid,c)
            refs=self._verify_events(c,d["evidence"])
            d["evidence_references"]=[refs[e["id"]] for e in d["evidence"]]
            d["limitations"]="Human dispositions and retests are attestations, not automated proof. Hashes detect accidental changes, not an administrator rewriting database and hashes."
            d["retention"]=RETENTION
        payload=canon(d).encode()
        return {"report":d,"sha256":sha(payload)}
