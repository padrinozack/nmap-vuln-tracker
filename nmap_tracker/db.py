import sqlite3
SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY AUTOINCREMENT, started TEXT, nmap_cmd TEXT, target TEXT);
CREATE TABLE IF NOT EXISTS hosts (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, address TEXT, hostname TEXT, status TEXT, os_family TEXT, os_gen TEXT);
CREATE TABLE IF NOT EXISTS ports (id INTEGER PRIMARY KEY AUTOINCREMENT, host_id INTEGER, protocol TEXT, port INTEGER, state TEXT, reason TEXT, service_name TEXT, product TEXT, version TEXT, cpe TEXT);
CREATE TABLE IF NOT EXISTS vulns (id INTEGER PRIMARY KEY AUTOINCREMENT, port_id INTEGER, script_id TEXT, title TEXT, cvss REAL, cve TEXT, output TEXT);
"""
def connect(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path); conn.execute("PRAGMA foreign_keys = ON;"); return conn
def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA); conn.commit()
def insert(conn: sqlite3.Connection, sql: str, params):
    cur = conn.cursor(); cur.execute(sql, tuple(params)); conn.commit(); return int(cur.lastrowid)
