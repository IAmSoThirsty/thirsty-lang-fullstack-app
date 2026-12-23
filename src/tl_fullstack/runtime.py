"""Native Thirsty-Lang task decisions and bounded canonical JSON."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess

ROOT=Path(__file__).resolve().parent
MAX_BODY=65536
MAX_ATTACHMENT=32768
USER=re.compile(r"[a-z][a-z0-9-]{0,31}\Z",re.ASCII)
FILENAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}\.txt\Z",re.ASCII)
ID=re.compile(r"[a-f0-9]{32}\Z",re.ASCII)
TOKEN=re.compile(r"[A-Za-z0-9_-]{43}\Z",re.ASCII)
ACTIONS=frozenset(("login","logout","list","me","events","admin","download","create","update","upload","delete"))
DENIALS={400:{"invalid_login"},401:{"session_required"},403:{"admin_required","request_proof_required","write_grant_required"},
         404:{"not_found"},409:{"revision_conflict"},422:{"invalid_input"}}

class Error(Exception):
    def __init__(self,status,code):
        self.status=status
        self.code=code

def wire(value):
    return json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode()

def sha(data):
    return hashlib.sha256(data).hexdigest()

def pairs(rows):
    obj={}
    for k,v in rows:
        if k in obj:
            raise ValueError("duplicate_field")
        obj[k]=v
    return obj

def reject_constant(_):
    raise ValueError("not_finite")

def parse(data):
    try:
        return json.loads(data.decode("utf-8"),object_pairs_hook=pairs,parse_constant=reject_constant)
    except (ValueError,TypeError,RecursionError) as exc:
        raise Error(400,"invalid_json") from exc

def matches(p,x):
    return isinstance(x,str) and p.fullmatch(x) is not None
def positive(n,maximum=10000000):
    return type(n) is int and 1<=n<=maximum

def plain(value,limit,allow_newline=False):
    if not isinstance(value,str) or len(value)>limit:
        return False
    if any((ord(c)<32 and not (allow_newline and c in "\n\t")) or ord(c)==127 for c in value):
        return False
    try:
        value.encode("utf-8")
    except UnicodeError:
        return False
    return True

def attachment_size(obj):
    if (not isinstance(obj,dict) or obj.keys()!={"rev","name","text"} or not positive(obj["rev"])
            or not matches(FILENAME,obj["name"]) or not plain(obj["text"],MAX_ATTACHMENT,True)):
        return 0
    return len(obj["text"].encode("utf-8"))

class Native:
    def __init__(self,runtime="thirsty"):
        exe=shutil.which(str(runtime))
        if not exe:
            raise Error(503,"runtime_missing")
        self.exe=str(Path(exe).absolute())
        try:
            p=subprocess.run([self.exe,"--version"],capture_output=True,timeout=40,check=False)
            if p.returncode or p.stderr or p.stdout!=b"Thirsty-Lang 0.9.25\n":
                raise ValueError
        except (OSError,ValueError,subprocess.TimeoutExpired) as exc:
            raise Error(503,"runtime_unavailable") from exc
        self.rhash=sha((ROOT/"policy.tarl").read_bytes())
        self.ahash=sha(wire({p:sha((ROOT/p).read_bytes()) for p in ("runtime.py","app.py","store.py","policy.thirsty")}))
    def decide(self,context):
        try:
            p=subprocess.run([self.exe,"run","--policy",str(ROOT/"policy.tarl"),"--authority","tasks:"+context["role"],
                       "--max-stdin-bytes","4096","--max-stdout-bytes","512","--max-steps","12000",
                       str(ROOT/"policy.thirsty")],input=wire(context)+b"\n",capture_output=True,check=False,timeout=40)
            d=parse(p.stdout)
            if p.returncode or p.stderr or not isinstance(d,dict) or d.keys()!={"action","status","reason"}:
                raise ValueError
            if d["action"]==context["op"] and d["action"] in ACTIONS and d["status"]==200 and d["reason"]=="approved":
                return
            if d["action"]!="deny" or d["reason"] not in DENIALS.get(d["status"],()):
                raise ValueError
        except (Error,ValueError,TypeError,OSError,subprocess.TimeoutExpired) as exc:
            raise Error(503,"authorization_unavailable") from exc
        raise Error(d["status"],d["reason"])
