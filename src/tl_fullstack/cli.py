"""Local commands to seed, launch and copy the governed task manager."""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

from .app import App, Server
from .runtime import Error, parse, wire
from .store import copy_database, initialize

def main(argv=None):
    p=argparse.ArgumentParser(prog="tl-tasks",description="Governed loopback task manager.")
    p.add_argument("command",choices=("init","serve","backup","restore","registration"))
    p.add_argument("--db",required=True,type=Path)
    p.add_argument("--seed",type=Path)
    p.add_argument("--copy",type=Path)
    p.add_argument("--port",type=int,default=8090)
    p.add_argument("--runtime",default="thirsty")
    a=p.parse_args(argv)
    if (a.command=="init")!=(a.seed is not None) or (a.command in ("backup","restore"))!=(a.copy is not None):
        p.error("init requires --seed; backup and restore require --copy")
    try:
        if a.command=="init":
            with a.seed.open("rb") as f:
                data=f.read(8193)
            if len(data)>8192:
                raise Error(413,"seed_size")
            initialize(a.db,parse(data))
            print("initialized")
        elif a.command in ("backup","restore"):
            source,target=(a.db,a.copy) if a.command=="backup" else (a.copy,a.db)
            copy_database(source,target)
            print("copied; sessions excluded")
        else:
            app=App(a.db,runtime=a.runtime)
            if a.command=="registration":
                sys.stdout.buffer.write(wire(app.registration())+b"\n")
            else:
                with Server(a.port,app) as server:
                    print(f"tl-tasks listening on {server.origin}",flush=True)
                    server.serve_forever(poll_interval=.1)
        return 0
    except Error as exc:
        print(exc.code,file=sys.stderr)
        return 2
    except OSError:
        print("local_io_error",file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 0

if __name__=="__main__":
    raise SystemExit(main())
