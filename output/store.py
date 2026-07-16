import json
import sqlite3
import time
from datetime import datetime


DEFAULT_DB = 'omap.db'


class ScanStore:
    def __init__(self, db_path=DEFAULT_DB):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute(
                '''
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    created REAL NOT NULL,
                    json TEXT NOT NULL
                )
                '''
            )
            conn.execute('CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target)')
            conn.commit()
        finally:
            conn.close()

    def save(self, target, scan_data):
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute(
                'INSERT INTO scans (target, timestamp, created, json) VALUES (?, ?, ?, ?)',
                (
                    target,
                    datetime.now().isoformat(),
                    time.time(),
                    json.dumps(scan_data, default=str),
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def latest(self, target, limit=2):
        conn = sqlite3.connect(self.db_path)
        try:
            rows = conn.execute(
                'SELECT json FROM scans WHERE target = ? ORDER BY created DESC LIMIT ?',
                (target, limit),
            ).fetchall()
            return [json.loads(row[0]) for row in rows]
        finally:
            conn.close()

    def targets(self):
        conn = sqlite3.connect(self.db_path)
        try:
            rows = conn.execute(
                'SELECT DISTINCT target FROM scans ORDER BY target'
            ).fetchall()
            return [row[0] for row in rows]
        finally:
            conn.close()
