"""Owned local HTTP, database and browser acceptance tests."""
from __future__ import annotations

from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import selectors
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from jsonschema import Draft202012Validator, FormatChecker
from playwright.sync_api import expect, sync_playwright

from tl_fullstack import runtime
from tl_fullstack.app import App, Server
from tl_fullstack.runtime import wire
from tl_fullstack.store import initialize

ROOT=Path(__file__).resolve().parents[1]
ACCOUNTS=json.loads((ROOT/"fixtures/accounts.sample.json").read_text())
SCHEMA=json.loads((ROOT/"contracts/host-adapter.schema.json").read_text())
CLI=[str(Path(sys.executable).parent/"tl-tasks")] if os.environ.get("TASKS_INSTALLED") else [sys.executable,"-m","tl_fullstack.cli"]
DEFAULT={"title":"Inventory review","description":"Count remaining stock","state":"pending"}

def hap(obj,kind="receipt"):
    Draft202012Validator({"$defs":SCHEMA["$defs"],"$ref":f"#/$defs/{kind}"},format_checker=FormatChecker()).validate(obj)

@contextmanager
def serve(db,**kwargs):
    app=App(db,**kwargs)
    with Server(0,app) as server:
        t=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.05},daemon=True)
        t.start()
        try:
            yield server
        finally:
            server.shutdown()
            t.join(4)

def call(server,method,path,data=None,cookie=None,csrf=None,origin=True,extra=None,decode=True):
    headers=dict(extra or {})
    if cookie:
        headers["Cookie"]=cookie
    if csrf:
        headers["X-CSRF-Token"]=csrf
    if method=="POST" and origin:
        headers["Origin"]=server.origin if origin is True else origin
    if data is not None:
        headers["Content-Type"]="application/json"
        data=wire(data)
    conn=http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=55)
    try:
        conn.request(method,path,body=data,headers=headers)
        r=conn.getresponse()
        body=r.read()
        return r.status,json.loads(body) if decode else body,{k.lower():v for k,v in r.getheaders()}
    finally:
        conn.close()

def sign_in(server,name,good=True):
    s,data,h=call(server,"POST","/api/login",{"user":name,"password":ACCOUNTS[name]["password"] if good else "incorrect-fixture-password"})
    if not good:
        return s,data
    if s!=200:
        raise AssertionError((s,data))
    return h["set-cookie"].split(";",1)[0],data["csrf"]

class Verify(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db=Path(self.temp.name,"tasks.db")
        initialize(self.db,ACCOUNTS)

    def query(self,sql,args=()):
        with sqlite3.connect(self.db) as c:
            return c.execute(sql,args).fetchall()

    def cli(self,command,*args,code=0):
        out=subprocess.run([*CLI,command,*args],capture_output=True,timeout=60,check=False)
        self.assertEqual(out.returncode,code,out.stderr)
        return out.stdout

    def test_01_real_chromium_two_sessions_ui_and_live_events(self):
        chromium=os.environ.get("TASKS_CHROMIUM")
        if not chromium:
            self.skipTest("TASKS_CHROMIUM not specified")
        proc=subprocess.Popen([*CLI,"serve","--db",str(self.db),"--port","0"],
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout,selectors.EVENT_READ)
                self.assertTrue(selector.select(55),"application did not listen")
            line=proc.stdout.readline().decode().strip()
            self.assertTrue(line.startswith("tl-tasks listening on http://127.0.0.1:"),line)
            url=line.rsplit(" ",1)[-1]
            with sync_playwright() as pw:
                b=pw.chromium.launch(executable_path=chromium,headless=True)
                print("Chromium",b.version)
                owner=b.new_context(viewport={"width":375,"height":820},accept_downloads=True)
                adm=b.new_context()
                owner.route("**/*", lambda r: r.continue_() if r.request.url.startswith(url+"/") else r.abort())
                adm.route("**/*", lambda r: r.continue_() if r.request.url.startswith(url+"/") else r.abort())
                p=owner.new_page()
                dashboard=adm.new_page()
                p.set_default_timeout(45000)
                dashboard.set_default_timeout(45000)
                errors=[]
                for page,user in ((p,"editor"),(dashboard,"admin")):
                    page.on("pageerror",lambda e:errors.append(str(e)))
                    page.goto(url+"/",wait_until="domcontentloaded")
                    expect(page.get_by_role("main")).to_be_visible()
                    page.get_by_label("Username").fill(user)
                    page.get_by_label("Password").fill(ACCOUNTS[user]["password"])
                    page.get_by_role("button",name="Sign in").click()
                    expect(page.get_by_text(f"{user} ({user})")).to_be_visible(timeout=45000)
                expect(dashboard.get_by_role("heading",name="Administrator overview")).to_be_visible()
                self.assertTrue(p.evaluate("document.documentElement.scrollWidth <= window.innerWidth"))
                p.get_by_label("New task title").fill("Live inventory proof")
                p.get_by_label("New task description").fill("Owned browser fixture")
                p.get_by_role("button",name="Create task").click()
                expect(p.get_by_role("heading",name="Live inventory proof")).to_be_visible(timeout=45000)
                expect(dashboard.get_by_role("heading",name="Live inventory proof")).to_be_visible(timeout=45000)
                card=p.get_by_role("list",name="Task records").locator("li.task").filter(has_text="Live inventory proof")
                card.get_by_label("Task state").select_option("done")
                card.get_by_role("button",name="Save changes").click()
                expect(card.get_by_text("State: done")).to_be_visible(timeout=45000)
                expect(dashboard.get_by_text("State: done")).to_be_visible(timeout=45000)
                card.get_by_label("Text attachment").set_input_files(
                    {"name":"note.txt","mimeType":"text/plain","buffer":b"Inventory browser attachment\n"})
                card.get_by_role("button",name="Attach file").click()
                link=card.get_by_role("link",name="note.txt")
                expect(link).to_be_visible(timeout=45000)
                with p.expect_download(timeout=45000) as downloaded:
                    link.click()
                self.assertEqual(downloaded.value.path().read_bytes(),b"Inventory browser attachment\n")
                p.get_by_role("button",name="Sign out").click()
                expect(p.get_by_role("heading",name="Sign in")).to_be_visible(timeout=45000)
                self.assertFalse(errors,errors)
                b.close()
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.communicate(timeout=10)

    def test_02_roles_cross_owner_and_csrf_do_not_mutate(self):
        with serve(self.db) as s:
            editor, proof=sign_in(s,"editor")
            viewer, read_proof=sign_in(s,"viewer")
            other, other_proof=sign_in(s,"other")
            status,a,_=call(s,"POST","/api/tasks",DEFAULT,editor,proof)
            self.assertEqual(status,201)
            task=f"/api/tasks/{a['id']}"
            before=self.query("SELECT id,title,rev FROM tasks")
            self.assertEqual(call(s,"POST","/api/tasks",DEFAULT,viewer,read_proof)[0],403)
            self.assertEqual(call(s,"POST",task,{**DEFAULT,"rev":1},other,other_proof)[0],404)
            self.assertEqual(call(s,"POST",task,{**DEFAULT,"rev":1},editor)[0],403)
            self.assertEqual(call(s,"POST",task,{**DEFAULT,"rev":1},editor,proof,origin="http://127.0.0.1:1")[0],403)
            self.assertEqual(call(s,"GET","/api/admin",cookie=editor)[0],403)
            self.assertEqual(call(s,"GET","/api/tasks",cookie=viewer)[1]["tasks"],[])
            self.assertEqual(self.query("SELECT id,title,rev FROM tasks"),before)

    def test_03_revision_upload_delete_and_hap(self):
        with serve(self.db) as s:
            editor,csrf=sign_in(s,"editor")
            _,r,_=call(s,"POST","/api/tasks",DEFAULT,editor,csrf)
            path="/api/tasks/"+r["id"]
            self.assertEqual(call(s,"POST",path,{**DEFAULT,"state":"done","rev":1},editor,csrf)[0],200)
            self.assertEqual(call(s,"POST",path,{**DEFAULT,"rev":1},editor,csrf)[0],409)
            self.assertEqual(call(s,"POST",path+"/attachments",{"rev":2,"name":"../bad.txt","text":"x"},editor,csrf)[0],422)
            st,attachment,_=call(s,"POST",path+"/attachments",{"rev":2,"name":"valid.txt","text":"fixture\n"},editor,csrf)
            self.assertEqual(st,201)
            remote=path+"/attachments/"+attachment["attachment_id"]
            d,body,headers=call(s,"GET",remote,cookie=editor,decode=False)
            self.assertEqual((d,body),(200,b"fixture\n"))
            self.assertEqual(headers["content-disposition"],'attachment; filename="valid.txt"')
            self.assertEqual(call(s,"POST",path+"/delete",{"rev":3},editor,csrf)[0],200)
            self.assertEqual(self.query("SELECT COUNT(*) FROM attachments"),[(0,)])
            self.assertEqual(self.query("SELECT kind FROM events ORDER BY seq"),
                             [("create",),("update",),("upload",),("delete",)])
            audits=self.query("SELECT receipt FROM audit ORDER BY seq")
            self.assertEqual(len(audits),4)
            for record, in audits:
                hap(json.loads(record))

    def test_04_audit_failure_rolls_back_task_events_mail(self):
        self.query("CREATE TRIGGER block_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'fixture'); END")
        with serve(self.db) as s:
            e,c=sign_in(s,"editor")
            self.assertEqual(call(s,"POST","/api/tasks",DEFAULT,e,c)[0],503)
        for table in ("tasks","events","notifications","audit"):
            self.assertEqual(self.query(f"SELECT COUNT(*) FROM {table}"),[(0,)])

    def test_05_real_backup_restore_reopens_payloads_without_sessions(self):
        backup=Path(self.temp.name,"backup.db")
        restored=Path(self.temp.name,"restored.db")
        with serve(self.db) as s:
            e,c=sign_in(s,"editor")
            _,t,_=call(s,"POST","/api/tasks",DEFAULT,e,c)
            path="/api/tasks/"+t["id"]
            _,a,_=call(s,"POST",path+"/attachments",{"rev":1,"name":"saved.txt","text":"restore this"},e,c)
            self.cli("backup","--db",str(self.db),"--copy",str(backup))
            self.cli("restore","--db",str(restored),"--copy",str(backup))
            self.assertEqual(call(s,"GET","/api/me",cookie=e)[0],200)
        self.assertEqual(restored.stat().st_mode & 0o777,0o600)
        with serve(restored) as s:
            self.assertEqual(call(s,"GET","/api/me",cookie=e)[0],401)
            restored_cookie,_=sign_in(s,"editor")
            plist=call(s,"GET","/api/tasks",cookie=restored_cookie)[1]["tasks"]
            self.assertEqual((plist[0]["title"],plist[0]["rev"]),(DEFAULT["title"],2))
            self.assertEqual(call(s,"GET",path+"/attachments/"+a["attachment_id"],cookie=restored_cookie,decode=False)[1],b"restore this")

    def test_06_session_expiration_and_cookie_flags(self):
        clock=[1000]
        with serve(self.db,clock=lambda:clock[0]) as s:
            self.assertEqual(sign_in(s,"editor",False),(401,{"error":"credentials_invalid"}))
            status,who,h=call(s,"POST","/api/login",{"user":"editor","password":ACCOUNTS["editor"]["password"]})
            self.assertEqual(status,200)
            self.assertIn("HttpOnly",h["set-cookie"])
            self.assertIn("SameSite=Strict",h["set-cookie"])
            e=h["set-cookie"].split(";",1)[0]
            clock[0]=1899
            self.assertEqual(call(s,"GET","/api/me",cookie=e)[0],200)
            clock[0]=1900
            self.assertEqual(call(s,"GET","/api/me",cookie=e)[0],401)

    def test_07_native_tarl_denies_before_state_changes(self):
        with serve(self.db) as s, tempfile.TemporaryDirectory() as altered:
            e,c=sign_in(s,"editor")
            target=Path(altered)
            for name in ("policy.thirsty","policy.tarl"):
                shutil.copyfile(runtime.ROOT/name,target/name)
            (target/"policy.tarl").write_text("when true => DENY\n")
            with patch.object(runtime,"ROOT",target):
                status,data,_=call(s,"POST","/api/tasks",DEFAULT,e,c)
            self.assertEqual((status,data),(503,{"error":"authorization_unavailable"}))
            self.assertEqual(self.query("SELECT COUNT(*) FROM tasks"),[(0,)])

    def test_08_configuration_and_local_seed_entrypoint(self):
        db=Path(self.temp.name,"fixture-from-cli.db")
        self.cli("init","--db",str(db),"--seed",str(ROOT/"fixtures/accounts.sample.json"))
        self.assertEqual(db.stat().st_mode&0o777,0o600)
        hap(json.loads(self.cli("registration","--db",str(db))),"register")
        self.cli("init","--db",str(db),"--seed",str(ROOT/"fixtures/accounts.sample.json"),code=2)


if __name__=="__main__":
    unittest.main(verbosity=2)
