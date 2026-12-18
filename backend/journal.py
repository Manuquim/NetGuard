"""Bounded local snapshots, address changes and access events."""
import json
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path


class Journal:
    def __init__(self,path):
        self.lock=threading.Lock()
        self.path=Path(path)
        self.path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, ts INTEGER, source TEXT, message TEXT)")
            db.execute("CREATE TABLE IF NOT EXISTS samples (id INTEGER PRIMARY KEY, ts INTEGER, source TEXT, addresses TEXT, counts TEXT, rows TEXT)")

    @staticmethod
    def _event(db,now,source,message):
        db.execute("INSERT INTO events(ts,source,message) VALUES (?,?,?)",(now,source,message))
        db.execute("DELETE FROM events WHERE id <= (SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET 1000)")

    def log(self,source,message):
        with self.lock, closing(sqlite3.connect(self.path)) as db, db:
            self._event(db,int(time.time()),source,message)

    def capture(self,source,data):
        now=int(time.time())
        counts=[sum(r["direction"]==d for r in data["rows"]) for d in ("input","output","listen","unknown")]
        addresses=sorted([name,addr] for name,_,addr,_ in data["inventory"]["interfaces"])
        rows=[[r["app"],r["scope"],r["proto"],r["local"],r["remote"],r["direction"]] for r in data["rows"][:250]]
        with self.lock, closing(sqlite3.connect(self.path)) as db, db:
            prev=db.execute("SELECT ts,addresses FROM samples WHERE source=? ORDER BY id DESC LIMIT 1",(source,)).fetchone()
            if not prev or now-prev[0]>=10:
                old=json.loads(prev[1]) if prev else []
                if old and addresses and old!=addresses:
                    past=set(map(tuple,old))
                    current=set(map(tuple,addresses))
                    diff=[" ".join(x) for x in sorted(past ^ current)]
                    msg="Cambio de IP · "+", ".join(diff[:8])
                    self._event(db,now,source,msg)
                db.execute("INSERT INTO samples(ts,source,addresses,counts,rows) VALUES (?,?,?,?,?)",
                           (now,source,json.dumps(addresses or old),json.dumps(counts),json.dumps(rows)))
                db.execute("DELETE FROM samples WHERE source=? AND id NOT IN (SELECT id FROM samples WHERE source=? ORDER BY id DESC LIMIT 360)",(source,source))
            data["history"]=[[i,t,*json.loads(c)] for i,t,c in db.execute("SELECT id,ts,counts FROM samples WHERE source=? ORDER BY id DESC LIMIT 360",(source,))]
            data["events"]=db.execute("SELECT ts,source,message FROM events WHERE source IN (?, 'Acceso') ORDER BY id DESC LIMIT 100",(source,)).fetchall()

    def detail(self,source,sample_id):
        with self.lock, closing(sqlite3.connect(self.path)) as db:
            record=db.execute("SELECT rows FROM samples WHERE source=? AND id=?",(source,sample_id)).fetchone()
            return json.loads(record[0]) if record else []
