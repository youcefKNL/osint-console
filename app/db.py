"""Persistance SQLite minimale pour OSINT Console.

Deux tables seulement :
  - settings  : clé/valeur (ex. clé API HaveIBeenPwned). Jamais exposée en clair par l'API.
  - watchlist : cibles de surveillance d'exposition + empreinte du dernier contrôle.

La base (osint.db) reste locale et n'est jamais versionnée (voir .gitignore).
"""
from __future__ import annotations

import datetime
import os
import sqlite3
from pathlib import Path

DB_PATH = os.getenv("OSINT_DB", str(Path(__file__).resolve().parent.parent / "osint.db"))


def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    return c


def init() -> None:
    with _conn() as c:
        c.execute(
            """CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT
            )"""
        )
        c.execute(
            """CREATE TABLE IF NOT EXISTS watchlist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,                  -- email | domain | ip
                value TEXT NOT NULL,
                label TEXT DEFAULT '',
                added_at TEXT NOT NULL,
                last_check TEXT DEFAULT '',
                last_fingerprint TEXT DEFAULT '[]',  -- JSON : liste triée des items connus
                last_summary TEXT DEFAULT '{}',      -- JSON : dernier résumé affichable
                UNIQUE(kind, value)
            )"""
        )


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def watch_add(kind: str, value: str, label: str = "") -> dict:
    with _conn() as c:
        c.execute(
            "INSERT INTO watchlist(kind,value,label,added_at) VALUES(?,?,?,?) "
            "ON CONFLICT(kind,value) DO UPDATE SET label=excluded.label",
            (kind, value, label, _now()),
        )
        row = c.execute("SELECT * FROM watchlist WHERE kind=? AND value=?", (kind, value)).fetchone()
        return dict(row)


def watch_list() -> list[dict]:
    with _conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM watchlist ORDER BY id DESC").fetchall()]


def watch_get(wid: int) -> dict | None:
    with _conn() as c:
        row = c.execute("SELECT * FROM watchlist WHERE id=?", (wid,)).fetchone()
        return dict(row) if row else None


def watch_remove(wid: int) -> bool:
    with _conn() as c:
        cur = c.execute("DELETE FROM watchlist WHERE id=?", (wid,))
        return cur.rowcount > 0


def watch_update(wid: int, fingerprint: str, summary: str) -> None:
    with _conn() as c:
        c.execute(
            "UPDATE watchlist SET last_check=?, last_fingerprint=?, last_summary=? WHERE id=?",
            (_now(), fingerprint, summary, wid),
        )


def get_setting(key: str, default: str = "") -> str:
    with _conn() as c:
        row = c.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return row["value"] if row and row["value"] is not None else default


def set_setting(key: str, value: str) -> None:
    with _conn() as c:
        c.execute(
            "INSERT INTO settings(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )
