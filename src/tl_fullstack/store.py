"""SQLite reference host with action-time state checks and atomic evidence."""
from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import sqlite3
from contextlib import closing, contextmanager
from uuid import uuid4

import bcrypt

from .runtime import Error, USER, matches, sha, wire

SCHEMA_VERSION=1
SCHEMA=(
 "CREATE TABLE accounts(name TEXT PRIMARY KEY, role TEXT NOT NULL, password_hash BLOB NOT NULL)",
 "CREATE TABLE sessions(token_hash TEXT PRIMARY KEY,name TEXT NOT NULL REFERENCES accounts(name),csrf TEXT NOT NULL,expires INTEGER NOT NULL)",
 "CREATE INDEX session_expiry ON sessions(expires)",
 """CREATE TABLE tasks(id TEXT PRIMARY KEY,owner TEXT NOT NULL REFERENCES accounts(name),title TEXT NOT NULL,
    description TEXT NOT NULL,state TEXT NOT NULL,rev INTEGER NOT NULL)""",
 "CREATE INDEX owned_tasks ON tasks(owner,id)",
 """CREATE TABLE attachments(id TEXT PRIMARY KEY, task TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    name TEXT NOT NULL, text TEXT NOT NULL, size INTEGER NOT NULL, UNIQUE(task,name))""",
 "CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT,owner TEXT NOT NULL,task TEXT NOT NULL,kind TEXT NOT NULL,rev INTEGER NOT NULL)",
 "CREATE INDEX owned_events ON events(owner,seq)",
 "CREATE TABLE notifications(seq INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL,task TEXT NOT NULL,kind TEXT NOT NULL)",
 "CREATE TABLE audit(seq INTEGER PRIMARY KEY AUTOINCREMENT,task TEXT NOT NULL,receipt TEXT NOT NULL)",
)

def allow_scope(session,row):
    return row is not None and (session["role"]=="admin" or row["owner"]==session["name"])

def exclusive(path):
    path=Path(path).absolute()
    try:
        fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        os.close(fd)
        return path
    except OSError as exc:
        raise Error(409,"destination_not_new") from exc

def password(value):
    try:
        data=value.encode() if isinstance(value,str) else b""
    except UnicodeError:
        data=b""
    return data if 12<=len(data)<=72 else None

def validate_seed(rows):
    if not isinstance(rows,dict) or not 2<=len(rows)<=16:
        raise Error(422,"invalid_seed")
    for user,entry in rows.items():
        if (not matches(USER,user) or not isinstance(entry,dict) or entry.keys()!={"role","password"}
                or not isinstance(entry["role"],str) or entry["role"] not in {"viewer","editor","admin"}
                or password(entry["password"]) is None):
            raise Error(422,"invalid_seed")

def initialize(db,rows):
    validate_seed(rows)
    path=exclusive(db)
    try:
        with closing(sqlite3.connect(path)) as c:
            c.execute("PRAGMA foreign_keys=ON")
            for stmt in SCHEMA:
                c.execute(stmt)
            c.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            c.executemany("INSERT INTO accounts VALUES(?,?,?)",[
                (user,x["role"],bcrypt.hashpw(password(x["password"]),bcrypt.gensalt(rounds=12)))
                for user,x in rows.items()])
            c.commit()
    except (sqlite3.Error,OSError) as exc:
        path.unlink(missing_ok=True)
        raise Error(503,"initialize_failed") from exc

def open_db(path,read=True):
    path=Path(path).absolute()
    c=sqlite3.connect(path.as_uri()+("?mode=ro" if read else "?mode=rw"),uri=True,timeout=2,isolation_level=None)
    c.row_factory=sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c

def check_db(c):
    if (c.execute("PRAGMA user_version").fetchone()[0]!=SCHEMA_VERSION
            or c.execute("PRAGMA quick_check").fetchone()[0]!="ok"
            or c.execute("PRAGMA foreign_key_check").fetchone() is not None):
        raise Error(422,"invalid_database")
    required={"accounts","sessions","tasks","attachments","events","notifications","audit"}
    tables={row[0] for row in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not required<=tables:
        raise Error(422,"invalid_database")

def copy_database(source,out):
    try:
        with closing(open_db(source)) as orig:
            check_db(orig)
            target=exclusive(out)
            try:
                with closing(sqlite3.connect(target)) as dest:
                    orig.backup(dest,pages=64,sleep=.05)
                    dest.execute("DELETE FROM sessions")
                    dest.commit()
                    check_db(dest)
            except (sqlite3.Error,Error,OSError):
                target.unlink(missing_ok=True)
                raise
    except sqlite3.Error as exc:
        raise Error(503,"copy_failed") from exc

class Store:
    def __init__(self,path):
        self.path=Path(path)
        try:
            with closing(open_db(path)) as c:
                check_db(c)
        except sqlite3.Error as exc:
            raise Error(503,"database_unavailable") from exc

    @contextmanager
    def tx(self,write=False):
        try:
            with closing(open_db(self.path,not write)) as c:
                c.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                yield c
                c.execute("COMMIT")
        except sqlite3.Error as exc:
            raise Error(503,"store_unavailable") from exc

    @staticmethod
    def who(c,token,now):
        if token is None:
            return None
        return c.execute("""SELECT s.token_hash,s.name,s.csrf,s.expires,a.role FROM sessions s JOIN accounts a
                           ON s.name=a.name WHERE s.token_hash=? AND s.expires>?""",(sha(token.encode()),now)).fetchone()

    def session(self,token,now):
        with self.tx() as c:
            row=self.who(c,token,now)
            return dict(row) if row else None

    @staticmethod
    def recheck(c,token,approved,now):
        actual=Store.who(c,token,now)
        if not actual or dict(actual)!=approved:
            raise Error(401,"session_changed")
        return dict(actual)

    def account(self,name):
        with self.tx() as c:
            row=c.execute("SELECT * FROM accounts WHERE name=?",(name,)).fetchone()
            return dict(row) if row else None

    def sign_in(self,account,now):
        token,csrf=secrets.token_urlsafe(32),secrets.token_urlsafe(32)
        with self.tx(True) as c:
            found=c.execute("SELECT * FROM accounts WHERE name=?",(account["name"],)).fetchone()
            if not found or dict(found)!=account:
                raise Error(401,"account_changed")
            c.execute("DELETE FROM sessions WHERE expires<=?",(now,))
            if c.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]>=128:
                raise Error(503,"session_capacity")
            c.execute("INSERT INTO sessions VALUES(?,?,?,?)",(sha(token.encode()),account["name"],csrf,now+900))
        return token,csrf

    def logout(self,token,approved,now):
        with self.tx(True) as c:
            self.recheck(c,token,approved,now)
            c.execute("DELETE FROM sessions WHERE token_hash=?",(approved["token_hash"],))

    def task(self,task):
        with self.tx() as c:
            row=c.execute("SELECT * FROM tasks WHERE id=?",(task,)).fetchone()
            return dict(row) if row else None

    def list(self,token,approved,now):
        with self.tx() as c:
            current=self.recheck(c,token,approved,now)
            owner=None if current["role"]=="admin" else current["name"]
            tasks=c.execute("SELECT * FROM tasks WHERE owner=? OR ? IS NULL ORDER BY rowid DESC LIMIT 256",(owner,owner))
            result=[]
            for t in tasks:
                row=dict(t)
                row["attachments"]=[dict(a) for a in c.execute("SELECT id,name,size FROM attachments WHERE task=? ORDER BY rowid",(t["id"],))]
                result.append(row)
            cursor=c.execute("SELECT COALESCE(MAX(seq),0) FROM events").fetchone()[0]
            return {"tasks":result,"cursor":cursor}

    def commit(self,op,token,approved,now,task,expected,payload,receipt):
        with self.tx(True) as c:
            current=self.recheck(c,token,approved,now)
            if op!="create":
                actual=c.execute("SELECT * FROM tasks WHERE id=?",(task,)).fetchone()
                if not allow_scope(current,actual):
                    raise Error(404,"not_found")
                if dict(actual)!=expected:
                    raise Error(409,"revision_conflict")
                owner=actual["owner"]
                revision=actual["rev"]+1
            else:
                if c.execute("SELECT COUNT(*) FROM tasks").fetchone()[0]>=256:
                    raise Error(503,"task_capacity")
                task,owner,revision=uuid4().hex,current["name"],1
            attachment_id=None
            if op=="create":
                c.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?)",(task,owner,payload["title"],payload["description"],payload["state"],revision))
            elif op=="update":
                c.execute("UPDATE tasks SET title=?,description=?,state=?,rev=? WHERE id=?",
                          (payload["title"],payload["description"],payload["state"],revision,task))
            elif op=="delete":
                c.execute("DELETE FROM tasks WHERE id=?",(task,))
            elif op=="upload":
                if c.execute("SELECT COUNT(*) FROM attachments WHERE task=?",(task,)).fetchone()[0]>=4:
                    raise Error(409,"attachment_capacity")
                if c.execute("SELECT 1 FROM attachments WHERE task=? AND name=?",(task,payload["name"])).fetchone():
                    raise Error(409,"attachment_name_exists")
                attachment_id=uuid4().hex
                c.execute("INSERT INTO attachments VALUES(?,?,?,?,?)",(attachment_id,task,payload["name"],payload["text"],len(payload["text"].encode())))
                c.execute("UPDATE tasks SET rev=? WHERE id=?",(revision,task))
            else:
                raise Error(400,"invalid_operation")
            c.execute("INSERT INTO events(owner,task,kind,rev) VALUES(?,?,?,?)",(owner,task,op,revision))
            c.execute("INSERT INTO notifications(owner,task,kind) VALUES(?,?,?)",(owner,task,op))
            c.execute("INSERT INTO audit(task,receipt) VALUES(?,?)",(task,wire(receipt).decode()))
            for table in ("events","notifications","audit"):
                c.execute(f"DELETE FROM {table} WHERE seq <= (SELECT MAX(seq)-2048 FROM {table})")
            return {"id":task,"rev":revision,"attachment_id":attachment_id}

    def attachment(self,token,approved,now,task,attachment):
        with self.tx() as c:
            current=self.recheck(c,token,approved,now)
            row=c.execute("""SELECT a.name,a.text,t.owner FROM attachments a JOIN tasks t ON t.id=a.task
                           WHERE a.id=? AND t.id=?""",(attachment,task)).fetchone()
            if not allow_scope(current,row):
                raise Error(404,"not_found")
            return row["name"],row["text"].encode()

    def feed(self,token,approved,now,after):
        with self.tx() as c:
            current=self.recheck(c,token,approved,now)
            owner=None if current["role"]=="admin" else current["name"]
            rows=c.execute("""SELECT seq,task,kind,rev FROM events WHERE seq>? AND (owner=? OR ? IS NULL)
                           ORDER BY seq LIMIT 100""",(after,owner,owner))
            return [dict(r) for r in rows]

    def admin(self,token,approved,now):
        with self.tx() as c:
            self.recheck(c,token,approved,now)
            return {"tasks":c.execute("SELECT COUNT(*) FROM tasks").fetchone()[0],
                    "attachments":c.execute("SELECT COUNT(*) FROM attachments").fetchone()[0],
                    "notifications":[dict(r) for r in c.execute(
                        "SELECT owner,task,kind FROM notifications ORDER BY seq DESC LIMIT 32")]}
