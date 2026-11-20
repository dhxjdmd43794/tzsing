#!/usr/bin/env python3
"""One-off offline migration. Stop the web container and back up the DB first."""
import argparse
import sqlite3
import time
from pathlib import Path


def compact(database, days=7):
    path = Path(database).resolve(strict=True)
    before = path.stat().st_size
    db = sqlite3.connect(path, timeout=30)
    try:
        if db.execute('PRAGMA quick_check').fetchone()[0] != 'ok':
            raise RuntimeError('database integrity check failed')
        cutoff = int(time.time()) // 60 - days * 1440
        with db:
            db.execute('''CREATE TEMP TABLE compact_history AS
                SELECT server,tag,(minute/5)*5 AS minute,AVG(up) AS up,AVG(down) AS down,
                       SUM(upload) AS upload,SUM(download) AS download
                FROM history WHERE minute>=? AND (upload!=0 OR download!=0)
                GROUP BY server,tag,(minute/5)*5''', (cutoff,))
            db.execute('DELETE FROM history')
            db.execute('INSERT INTO history SELECT * FROM compact_history')
            db.execute('DROP TABLE compact_history')
        # Incremental vacuum needs a one-off rebuild on existing auto_vacuum=NONE files.
        db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchall()
        db.execute('PRAGMA auto_vacuum=INCREMENTAL')
        db.execute('VACUUM')
        db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchall()
        if db.execute('PRAGMA quick_check').fetchone()[0] != 'ok':
            raise RuntimeError('post-migration integrity check failed')
        print(f'bytes_before={before} bytes_after={path.stat().st_size} '
              f'history_rows={db.execute("SELECT COUNT(*) FROM history").fetchone()[0]} '
              f'auto_vacuum={db.execute("PRAGMA auto_vacuum").fetchone()[0]}')
    finally:
        db.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('database')
    parser.add_argument('--days', type=int, default=7)
    parser.add_argument('--offline', action='store_true', required=True,
                        help='acknowledge the web container is stopped and backup exists')
    args = parser.parse_args()
    if not 1 <= args.days <= 90:
        parser.error('--days must be between 1 and 90')
    compact(args.database, args.days)
