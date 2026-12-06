"""SQLite storage for local projects and their current findings."""

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from jn_core.models import Finding
from jn_nexus.copilot import SEVERITY_ORDER


class ProjectStore:
    def __init__(self, path: Path) -> None:
        self.path = path

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(self.path)
        try:
            db.execute("PRAGMA foreign_keys = ON")
            with db:
                db.execute("""
                    CREATE TABLE IF NOT EXISTS projects (
                        id INTEGER PRIMARY KEY, name TEXT NOT NULL
                    )
                """)
                db.execute("""
                    CREATE TABLE IF NOT EXISTS findings (
                        id INTEGER PRIMARY KEY,
                        project INTEGER NOT NULL REFERENCES projects(id),
                        tool TEXT NOT NULL,
                        payload TEXT NOT NULL
                    )
                """)
                db.execute("INSERT OR IGNORE INTO projects VALUES (1, 'Default lab')")
            with db:
                yield db
        finally:
            db.close()

    def list_projects(self) -> list[dict]:
        with self.connection() as db:
            return [
                {"id": project_id, "name": name}
                for project_id, name in db.execute("SELECT id, name FROM projects ORDER BY id")
            ]

    def create_project(self, name: str) -> dict:
        with self.connection() as db:
            row = db.execute("INSERT INTO projects (name) VALUES (?)", (name,))
            return {"id": row.lastrowid, "name": name}

    def exists(self, project: int) -> bool:
        with self.connection() as db:
            return db.execute("SELECT 1 FROM projects WHERE id = ?", (project,)).fetchone() is not None

    def replace(self, project: int, tool: str, findings: list[Finding]) -> None:
        with self.connection() as db:
            db.execute("DELETE FROM findings WHERE project = ? AND tool = ?", (project, tool))
            db.executemany(
                "INSERT INTO findings (project, tool, payload) VALUES (?, ?, ?)",
                [(project, tool, finding.model_dump_json()) for finding in findings],
            )

    def clear(self, project: int) -> None:
        with self.connection() as db:
            db.execute("DELETE FROM findings WHERE project = ?", (project,))

    def findings(self, project: int) -> list[Finding]:
        with self.connection() as db:
            rows = db.execute("SELECT payload FROM findings WHERE project = ? ORDER BY id", (project,))
            findings = [Finding.model_validate_json(payload) for (payload,) in rows]
        return sorted(findings, key=lambda finding: SEVERITY_ORDER[finding.severity])
