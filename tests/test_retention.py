import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"backend"))
from journal import Journal


class Retention(unittest.TestCase):
    def test_consecutive_address_changes_keep_latest_thousand(self):
        with tempfile.TemporaryDirectory() as folder:
            journal=Journal(Path(folder)/"history.db")
            with closing(sqlite3.connect(journal.path)) as db:
                with db:
                    db.executemany("INSERT INTO events(ts,source,message) VALUES (0,'Acceso',?)",
                                   [(str(i),) for i in range(1000)])
                for i in range(3):
                    data={"rows":[],"inventory":{"interfaces":[("eth0",None,f"192.0.2.{i+1}",None)]}}
                    with patch("journal.time.time",return_value=10*i):
                        journal.capture("host",data)
                    with self.subTest(change=i):
                        self.assertEqual(db.execute("SELECT count(*),min(id),max(id) FROM events").fetchone(),
                                         (1000,1+i,1000+i))
                journal.log("Acceso","fin")
                self.assertEqual(db.execute("SELECT count(*),min(id),max(id) FROM events").fetchone(),
                                 (1000,4,1003))
