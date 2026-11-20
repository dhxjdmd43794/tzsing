import importlib.util
import pathlib
import sqlite3
import tempfile
import time
import unittest

spec = importlib.util.spec_from_file_location('compact_history', pathlib.Path(__file__).with_name('compact-history.py'))
migration = importlib.util.module_from_spec(spec)
spec.loader.exec_module(migration)


class CompactHistoryTest(unittest.TestCase):
    def test_compact_and_repeat_preserves_totals(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / 'db.sqlite'
            db = sqlite3.connect(path)
            db.executescript('''CREATE TABLE history(server TEXT,tag TEXT,minute INTEGER,up REAL,down REAL,upload INTEGER,download INTEGER,PRIMARY KEY(server,tag,minute));
                CREATE TABLE counters(total INTEGER); INSERT INTO counters VALUES(9999);
                CREATE TABLE users(name TEXT); INSERT INTO users VALUES('admin');''')
            minute = (int(time.time()) // 300 - 1) * 5
            db.executemany('INSERT INTO history VALUES(?,?,?,?,?,?,?)', [
                ('s','t',minute,1,2,10,20),('s','t',minute+1,2,3,30,40),
                ('s','idle',minute,0,0,0,0),('s','old',minute-8*1440,1,1,5,5)])
            db.commit()
            db.close()
            for _ in range(2):
                migration.compact(path)
                db = sqlite3.connect(path)
                self.assertEqual(db.execute('SELECT minute,upload,download FROM history').fetchall(), [(minute,40,60)])
                self.assertEqual(db.execute('SELECT total FROM counters').fetchone(), (9999,))
                self.assertEqual(db.execute('SELECT name FROM users').fetchone(), ('admin',))
                self.assertEqual(db.execute('PRAGMA auto_vacuum').fetchone(), (2,))
                db.close()


if __name__ == '__main__':
    unittest.main()
