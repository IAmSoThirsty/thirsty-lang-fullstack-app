"""Loopback-only server and host bridge. Native policy precedes all task effects."""
from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import re
import threading
import time
from uuid import uuid4

import bcrypt

from .runtime import (ACTIONS, Error, FILENAME, ID, MAX_ATTACHMENT, MAX_BODY, ROOT, TOKEN, USER, Native,
                      attachment_size, matches, parse, plain, positive, sha, wire)
from .store import Store, allow_scope, password

ASSETS={"/":("index.html","text/html; charset=utf-8"),"/app.js":("app.js","application/javascript; charset=utf-8"),
        "/app.css":("app.css","text/css; charset=utf-8")}
TASK_ROUTE=re.compile(r"/api/tasks/([a-f0-9]{32})(?:/attachments(?:/([a-f0-9]{32}))?)?\Z",re.ASCII)
CURSOR=re.compile(r"(?:0|[1-9][0-9]{0,15})\Z",re.ASCII)
LENGTH=re.compile(r"(?:0|[1-9][0-9]{0,5})\Z",re.ASCII)
CSP="default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"

class LoginLimit:
    def __init__(self):
        self.queue=deque()
        self.guard=threading.Lock()
    def take(self,now):
        with self.guard:
            while self.queue and self.queue[0]<=now-60:
                self.queue.popleft()
            if len(self.queue)>=30:
                raise Error(429,"login_rate_limited")
            self.queue.append(now)

class App:
    def __init__(self,database,runtime="thirsty",clock=time.time):
        self.store=Store(database)
        self.native=Native(runtime)
        self.clock=clock
        self.logins=LoginLimit()
        self.dummy=bcrypt.hashpw(b"non-account-fixture-placeholder",bcrypt.gensalt(rounds=12))

    def registration(self):
        return {"schema":"HAP-1","adapter_id":"tl-tasks","adapter_version":"0.1.0",
                "host_profile":"linux-loopback-sqlite-browser","owner":"Thirsty's Projects LLC",
                "adapter_sha256":self.native.ahash,"declared_capabilities":[
                {"capability_id":"tasks."+op,"action":op,"resource_selector":"tasks://local/"+op,
                 "input_schema_ref":"contracts/tasks.md#requests","output_schema_ref":"contracts/tasks.md#effects",
                 "max_bytes":MAX_BODY,"timeout_ms":47000,
                 "effect_class":"read" if op in {"list","me","download","events","admin"} else "write"}
                for op in sorted(ACTIONS)]}

    def verify(self,op,session,origin=False,csrf=False,visible=False,ref=None,data=None):
        obj=data if isinstance(data,dict) else {}
        if op=="login":
            valid=obj.keys()=={"user","password"} and matches(USER,obj["user"]) and password(obj["password"]) is not None
        elif op in {"create","update"}:
            keys={"title","description","state"} if op=="create" else {"title","description","state","rev"}
            valid=(obj.keys()==keys and plain(obj["title"],96) and obj["title"]==obj["title"].strip()
                   and plain(obj["description"],500,True) and isinstance(obj["state"],str)
                   and len(obj["state"])<=16 and (op=="create" or positive(obj["rev"])))
        elif op=="upload":
            valid=1<=attachment_size(obj)<=MAX_ATTACHMENT
        elif op=="delete":
            valid=obj.keys()=={"rev"} and positive(obj["rev"])
        else:
            valid=not obj
        ctx={"op":op,"role":session["role"] if session else "anonymous","session":session is not None,
             "same_origin":origin,"csrf":csrf,"visible":visible,"revision_ok":bool(ref and obj.get("rev")==ref["rev"]),
             "valid":bool(valid),"title":obj.get("title","") if valid and op in {"create","update"} else "",
             "description":obj.get("description","") if valid and op in {"create","update"} else "",
             "state":obj.get("state","") if valid and op in {"create","update"} else "",
             "size":attachment_size(obj) if op=="upload" else 0}
        self.native.decide(ctx)
        return ctx

    def audit(self,context,session,rid,task,data):
        action=context["op"]
        resource=f"tasks://local/{task}" if task else "tasks://local/collection"
        return {"schema":"HAP-1","request_id":rid,"adapter_id":"tl-tasks","capability_id":"tasks."+action,
                "action":action,"canonical_resource":resource,"authority_ref":"session:"+session["name"],
                "adapter_sha256":self.native.ahash,"input_sha256":sha(wire({"context":context,"payload":data})),"policy_sha256":self.native.rhash,
                "verdict":"ALLOW","reason_code":"approved","decided_at_utc":datetime.now(timezone.utc).isoformat(),
                "effect_state":"COMMITTED","audit_ref":"sqlite:audit:"+rid}

    def action(self,op,rid,token,data,origin,csrf_header,task=None,attachment=None):
        now=int(self.clock())
        session=self.store.session(token,now)
        csrf=bool(session and isinstance(csrf_header,str) and matches(TOKEN,csrf_header)
                  and hmac.compare_digest(session["csrf"],csrf_header))
        ref=self.store.task(task) if session and task else None
        visible=bool(session and allow_scope(session,ref))
        ctx=self.verify(op,session,origin,csrf,visible,ref,data)
        if op=="login":
            self.logins.take(self.clock())
            account=self.store.account(data["user"])
            hashed=account["password_hash"] if account else self.dummy
            good=bcrypt.checkpw(password(data["password"]),hashed)
            if not good or not account:
                raise Error(401,"credentials_invalid")
            new,csrf_token=self.store.sign_in(account,int(self.clock()))
            return 200,{"user":account["name"],"role":account["role"],"csrf":csrf_token},{
              "Set-Cookie":f"tl_session={new}; HttpOnly; SameSite=Strict; Path=/; Max-Age=900"}
        if op=="logout":
            self.store.logout(token,session,int(self.clock()))
            return 200,{"signed_out":True},{"Set-Cookie":"tl_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"}
        if op=="me":
            return 200,{"user":session["name"],"role":session["role"],"csrf":session["csrf"]},{}
        if op=="list":
            return 200,self.store.list(token,session,int(self.clock())),{}
        if op=="admin":
            return 200,self.store.admin(token,session,int(self.clock())),{}
        if op=="download":
            name,value=self.store.attachment(token,session,int(self.clock()),task,attachment)
            if not matches(FILENAME,name):
                raise Error(503,"stored_filename_invalid")
            return 200,value,{"Content-Type":"text/plain; charset=utf-8","Content-Disposition":f'attachment; filename="{name}"'}
        if op=="events":
            return 200,session,{}
        result=self.store.commit(op,token,session,int(self.clock()),task,ref,data,
                                 self.audit(ctx,session,rid,task,data))
        return (201 if op in {"create","upload"} else 200),result,{}

class Server(ThreadingHTTPServer):
    daemon_threads=True
    allow_reuse_address=True
    request_queue_size=32
    def __init__(self,port,app):
        if type(port) is not int or not 0<=port<=65535:
            raise Error(400,"invalid_port")
        self.app=app
        self.slots=threading.BoundedSemaphore(16)
        self.streams=threading.BoundedSemaphore(4)
        super().__init__(("127.0.0.1",port),Handler)
        self.origin=f"http://127.0.0.1:{self.server_port}"
    def process_request(self,req,addr):
        if not self.slots.acquire(blocking=False):
            try:
                req.settimeout(.2)
                req.sendall(b"HTTP/1.0 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(req)
            return
        try:
            super().process_request(req,addr)
        except Exception:
            self.slots.release()
            raise
    def process_request_thread(self,req,addr):
        try:
            super().process_request_thread(req,addr)
        finally:
            self.slots.release()

class Handler(BaseHTTPRequestHandler):
    server_version="tl-tasks"
    sys_version=""
    protocol_version="HTTP/1.0"
    def setup(self):
        self.request.settimeout(2)
        super().setup()
    def log_message(self,*args):
        pass

    def body(self):
        lengths=self.headers.get_all("Content-Length",[])
        if self.headers.get("Transfer-Encoding") is not None or len(lengths)>1:
            raise Error(400,"invalid_framing")
        if self.command!="POST":
            if lengths and lengths[0]!="0":
                raise Error(400,"invalid_framing")
            return None
        if len(lengths)!=1 or not LENGTH.fullmatch(lengths[0]):
            raise Error(411,"length_required")
        size=int(lengths[0])
        if not 1<=size<=MAX_BODY:
            raise Error(413,"body_size")
        if self.headers.get("Content-Type")!="application/json":
            raise Error(415,"json_required")
        data=self.rfile.read(size)
        if len(data)!=size:
            raise Error(400,"partial_body")
        return parse(data)

    def token(self):
        raw=self.headers.get_all("Cookie",[])
        if len(raw)!=1:
            return None
        values=[p.strip().split("=",1)[1] for p in raw[0].split(";") if p.strip().startswith("tl_session=")]
        return values[0] if len(values)==1 and matches(TOKEN,values[0]) else None

    def send_headers(self,status,headers,rid,length=None):
        self.send_response(status)
        self.send_header("Content-Type",headers.pop("Content-Type","application/json"))
        if length is not None:
            self.send_header("Content-Length",str(length))
        self.send_header("Cache-Control","no-store")
        self.send_header("Connection","close")
        self.send_header("Content-Security-Policy",CSP)
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Referrer-Policy","no-referrer")
        self.send_header("X-Request-ID",rid)
        for k,v in headers.items():
            self.send_header(k,v)
        self.end_headers()
        self.close_connection=True

    def route(self):
        m=self.command
        path=self.path
        routes={("POST","/api/login"):"login",("POST","/api/logout"):"logout",("GET","/api/me"):"me",
                ("GET","/api/tasks"):"list",("POST","/api/tasks"):"create",("GET","/api/admin"):"admin"}
        if (m,path) in routes:
            return routes[(m,path)],None,None,0
        if m=="GET" and path.startswith("/api/events"):
            prefix,sep,query=path.partition("?")
            if prefix!="/api/events" or (sep and not query.startswith("since=")):
                raise Error(400,"invalid_cursor")
            since=self.headers.get("Last-Event-ID") or (query[6:] if sep else "0")
            if not CURSOR.fullmatch(since):
                raise Error(400,"invalid_cursor")
            return "events",None,None,int(since)
        if m=="POST" and path.endswith("/delete") and (x:=TASK_ROUTE.fullmatch(path[:-7])) and path==f"/api/tasks/{x[1]}/delete":
            return "delete",x[1],None,0
        x=TASK_ROUTE.fullmatch(path)
        if x:
            task,attachment=x.groups()
            if attachment and m=="GET":
                return "download",task,attachment,0
            if not attachment and m=="POST":
                return ("upload" if path.endswith("/attachments") else "update"),task,None,0
        raise Error(404,"not_found")

    def event_stream(self,token,session,after,rid):
        slots=self.server.streams
        if not slots.acquire(blocking=False):
            raise Error(503,"event_capacity")
        try:
            self.send_headers(200,{"Content-Type":"text/event-stream; charset=utf-8"},rid)
            self.wfile.write(b": connected\n\n")
            self.wfile.flush()
            limit=time.monotonic()+3.0
            while time.monotonic()<limit:
                app=self.server.app
                records=app.store.feed(token,session,int(app.clock()),after)
                for e in records:
                    after=e["seq"]
                    self.wfile.write(f"id: {after}\ndata: ".encode()+wire(e)+b"\n\n")
                if records:
                    self.wfile.flush()
                time.sleep(.1)
        except (OSError,Error):
            pass
        finally:
            slots.release()

    def serve(self):
        rid=uuid4().hex
        headers={}
        try:
            if self.headers.get_all("Host",[]) != [self.server.origin.removeprefix("http://")]:
                raise Error(400,"invalid_origin_host")
            if self.command=="GET" and self.path in ASSETS:
                file,ctype=ASSETS[self.path]
                status,data=200,(ROOT/"static"/file).read_bytes()
                headers={"Content-Type":ctype}
            else:
                op,task,attachment,after=self.route()
                token=self.token()
                data=self.body()
                same=self.headers.get_all("Origin",[])==[self.server.origin]
                csrf=self.headers.get_all("X-CSRF-Token",[])
                status,data,headers=self.server.app.action(op,rid,token,data,same,csrf[0] if len(csrf)==1 else None,
                                                              task,attachment)
                if op=="events":
                    self.event_stream(token,data,after,rid)
                    return
        except Error as exc:
            status,data,headers=exc.status,{"error":exc.code},{}
        except TimeoutError:
            status,data,headers=408,{"error":"request_timeout"},{}
        except OSError:
            return
        raw=data if isinstance(data,bytes) else wire(data)
        try:
            self.send_headers(status,headers,rid,len(raw))
            self.wfile.write(raw)
        except OSError:
            pass
    do_GET=serve
    do_POST=serve
