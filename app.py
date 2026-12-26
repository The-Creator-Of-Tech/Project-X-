"""Loopback-only browser server. Start: python app.py."""
import argparse
import base64
import binascii
import hmac
import re
import secrets
import socket
import sqlite3
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs
from pathlib import Path
from core import Workspace, InputError, MAX_BYTES, canon, strict_json

STATIC=Path(__file__).resolve().parent/"static"
MAX_CONNECTIONS=8
MAX_BODY=MAX_BYTES*4//3+2048
IO_TIMEOUT=12
CONNECTION_DEADLINE=45
class Rejected(InputError):
    def __init__(self,status,message):
        super().__init__(message)
        self.status=status

class LocalServer(ThreadingHTTPServer):
    daemon_threads=True
    request_queue_size=12
    def __init__(self, *args, **kwargs):
        self.slots=threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(*args, **kwargs)
    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False):
            body=b'{"error":"Server busy; retry later."}'
            try:
                # Give a complete, already-arriving request header a short,
                # strictly bounded drain before sending 503. Closing a TCP
                # connection with unread request bytes can reset the response
                # on Windows. Never parse/execute a saturated request, read
                # more than 8 KiB, or wait for a declared request body.
                deadline = time.monotonic() + 0.15
                prefix = bytearray()
                while len(prefix) < 8192 and b"\r\n\r\n" not in prefix:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    request.settimeout(remaining)
                    try:
                        chunk = request.recv(min(2048, 8192 - len(prefix)))
                    except (TimeoutError, OSError):
                        break
                    if not chunk:
                        break
                    prefix.extend(chunk)
                request.settimeout(0.15)
                request.sendall(b"HTTP/1.0 503 Service Unavailable\r\nConnection: close\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: "+str(len(body)).encode()+b"\r\n\r\n"+body)
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request,address)
        except BaseException:
            self.slots.release()
            raise
    def process_request_thread(self,request,address):
        def close_transport():
            try:request.shutdown(socket.SHUT_RDWR)
            except OSError:pass
        deadline=threading.Timer(CONNECTION_DEADLINE,close_transport)
        deadline.daemon=True
        deadline.start()
        try:
            super().process_request_thread(request,address)
        finally:
            deadline.cancel()
            self.slots.release()

def server(workspace,port=8717):
    token=secrets.token_urlsafe(32)
    class Handler(BaseHTTPRequestHandler):
        server_version="ProjectX"
        sys_version=""
        def setup(self):
            self.request.settimeout(IO_TIMEOUT)
            super().setup()
        def log_message(self,fmt,*args):
            pass
        def hdr(self,name):
            values=self.headers.get_all(name,[])
            if len(values)>1:
                raise Rejected(400,"Ambiguous "+name+" header")
            return values[0] if values else None
        def send(self,code,body,mime="application/json; charset=utf-8",cookie=None):
            if not isinstance(body,bytes):
                body=canon(body).encode()
            self.close_connection=True
            self.send_response(code);self.send_header("Content-Type",mime)
            self.send_header("Content-Length",str(len(body)));self.send_header("Connection","close")
            self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff");self.send_header("Referrer-Policy","no-referrer")
            self.send_header("X-Frame-Options","DENY")
            self.send_header("Content-Security-Policy","default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            if cookie:self.send_header("Set-Cookie",cookie)
            self.end_headers();self.wfile.write(body)
        def authorized(self):
            cookies=[]
            for cookie in (self.hdr("Cookie") or "").split(";"):
                k,sep,v=cookie.strip().partition("=")
                if sep and k=="px_session":cookies.append(v)
            return len(cookies)==1 and cookies[0].isascii() and hmac.compare_digest(cookies[0],token)
        def query(self,query):
            fields=parse_qs(query,keep_blank_values=True,max_num_fields=12,encoding="utf-8",errors="strict")
            if any(len(v)!=1 for v in fields.values()):raise InputError("Duplicate query parameter")
            return {k:v[0] for k,v in fields.items()}
        def dispatch(self):
            host="127.0.0.1:"+str(self.server.server_port)
            expected_origin="http://"+host
            if self.hdr("Host")!=host:raise Rejected(403,"Invalid host")
            if len(self.path)>8192 or not self.path.startswith("/") or self.path.startswith("//"):raise Rejected(400,"Invalid request target")
            if self.hdr("Transfer-Encoding") is not None:raise Rejected(400,"Unsupported transfer encoding")
            if self.hdr("Expect") is not None:raise Rejected(417,"Unsupported expectation")
            if self.hdr("Content-Encoding") not in (None,"identity"):raise Rejected(400,"Unsupported content encoding")
            origin=self.hdr("Origin")
            if origin is not None and origin!=expected_origin:raise Rejected(403,"Cross-origin request denied")
            if self.hdr("Sec-Fetch-Site") not in (None,"none","same-origin"):raise Rejected(403,"Cross-site request denied")
            url=urlsplit(self.path)
            if url.scheme or url.netloc or url.fragment:raise Rejected(400,"Invalid request target")
            length=self.hdr("Content-Length")
            if self.command=="GET" and length not in (None,"0"):raise Rejected(400,"GET request body denied")
            q=self.query(url.query)
            if url.path=="/session" and self.command=="GET":
                t=q.get("token","")
                if set(q)!={"token"} or not t.isascii() or not hmac.compare_digest(t,token):raise Rejected(401,"Invalid session")
                self.close_connection=True
                self.send_response(303);self.send_header("Location","/");self.send_header("Referrer-Policy","no-referrer")
                self.send_header("Cache-Control","no-store");self.send_header("Set-Cookie","px_session="+token+"; HttpOnly; SameSite=Strict; Path=/")
                self.send_header("Content-Length","0");self.send_header("Connection","close");self.end_headers();return
            if not self.authorized():raise Rejected(401,"Start Project X using its session URL")
            if self.command=="GET":
                files={"/":("index.html","text/html"),"/app.js":("app.js","application/javascript"),"/style.css":("style.css","text/css")}
                if url.path in files:
                    file,mime=files[url.path]
                    self.send(200,(STATIC/file).read_bytes(),mime+"; charset=utf-8");return
                routes={"/api/overview":lambda:workspace.overview(),
                        "/api/search":lambda:workspace.search(q["site"],q["kind"],q.get("value",""),q["start"],q["end"],int(q.get("offset",0)),int(q.get("limit",50))),
                        "/api/source":lambda:workspace.source(q["id"]),
                        "/api/case":lambda:workspace.detail(q["id"]),
                        "/api/assist":lambda:workspace.assist(q["id"]),
                        "/api/report":lambda:workspace.report(q["id"]),
                        "/api/related":lambda:workspace.related(q["id"],int(q.get("minutes",15)),int(q.get("limit",20)))}
                if url.path not in routes:raise Rejected(404,"Not found")
                self.send(200,routes[url.path]());return
            if self.command!="POST":raise Rejected(405,"Method not allowed")
            ctype=self.hdr("Content-Type")
            if origin!=expected_origin or ctype is None or ctype.lower().replace(" ","") not in ("application/json","application/json;charset=utf-8"):
                raise Rejected(403,"Same-origin JSON required")
            routes={"/api/import":lambda b:workspace.ingest(b["site"],b["format"],b["name"],base64.b64decode(b["base64"],validate=True)),
                    "/api/case":lambda b:workspace.case(b["anchor"],b["title"]),
                    "/api/evidence":lambda b:workspace.add_evidence(b["case_id"],b["event_id"]),
                    "/api/disposition":lambda b:workspace.disposition(b["case_id"],b["status"],b["rationale"]),
                    "/api/task":lambda b:workspace.task(b["case_id"],b["title"],b["owner"]),
                    "/api/retest":lambda b:workspace.verify_task(b["case_id"],b["task_id"],b["verification"])}
            if url.path not in routes:raise Rejected(404,"Not found")
            if q:raise InputError("Query parameters are not supported on write routes")
            if length is None:raise Rejected(411,"Request length required")
            if re.fullmatch(r"-[0-9]{1,10}",length):raise Rejected(413,"Invalid or oversized request")
            if not re.fullmatch(r"[0-9]{1,10}",length):raise Rejected(400,"Invalid request length")
            size=int(length)
            if not 0<size<=MAX_BODY:raise Rejected(413,"Invalid or oversized request")
            raw=self.rfile.read(size)
            if len(raw)!=size:raise Rejected(400,"Truncated request")
            body=strict_json(raw.decode("utf-8"))
            if not isinstance(body,dict):raise InputError("JSON object required")
            self.send(200,routes[url.path](body))
        def error_response(self,code,message):
            try:self.send(code,{"error":message})
            except OSError:pass
        def run(self):
            try:self.dispatch()
            except Rejected as e:self.error_response(e.status,str(e))
            except InputError as e:self.error_response(400,str(e))
            except (ValueError,TypeError,KeyError,binascii.Error,RecursionError,OverflowError):self.error_response(400,"Invalid request or evidence; check format, scope and required fields.")
            except (BrokenPipeError,ConnectionResetError,socket.timeout):self.close_connection=True
            except sqlite3.OperationalError as e:
                if "locked" in str(e).lower() or "busy" in str(e).lower():self.error_response(503,"Workspace busy; retry later.")
                else:self.error_response(500,"Internal storage failure")
            except Exception:self.error_response(500,"Internal processing failure")
        do_GET=do_POST=do_PUT=do_DELETE=do_PATCH=do_HEAD=do_OPTIONS=run
    httpd=LocalServer(("127.0.0.1",port),Handler)
    return httpd,"http://127.0.0.1:"+str(httpd.server_port)+"/session?token="+token

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--port",type=int,default=8717)
    p.add_argument("--data",default=str(Path.home()/".project-x"/"workspace.sqlite"))
    p.add_argument("--no-browser",action="store_true")
    a=p.parse_args()
    httpd,url=server(Workspace(a.data),a.port)
    print("Project X is running on a private loopback session. Keep this URL private.",flush=True)
    print(url,flush=True)
    if not a.no_browser:webbrowser.open(url)
    try:httpd.serve_forever()
    except KeyboardInterrupt:pass
    finally:httpd.server_close()
