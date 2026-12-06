# SPDX-License-Identifier: AGPL-3.0-or-later
"""Candidate transactional approval queue. No live paths hard-coded."""
import json
import os
import sqlite3
import stat
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

class ApprovalQueue:
    def __init__(self, path, legacy):
        self.path, self.legacy = Path(path), Path(legacy)

    @contextmanager
    def transaction(self):
        # Private DB; reject symlink or unexpected owner/mode.
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
        except FileExistsError:
            pass
        s = self.path.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or s.st_mode & 0o077:
            raise RuntimeError("unsafe approval database")
        db = sqlite3.connect(str(self.path), timeout=10)
        try:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY)")
            db.execute("CREATE TABLE IF NOT EXISTS approvals (id TEXT PRIMARY KEY, status TEXT NOT NULL, data TEXT NOT NULL)")
            db.execute("CREATE INDEX IF NOT EXISTS approval_status ON approvals(status)")
            if not db.execute("SELECT 1 FROM meta WHERE key='legacy_imported'").fetchone():
                self._migrate(db)
                db.execute("INSERT INTO meta VALUES ('legacy_imported')")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def _migrate(self, db):
        if not self.legacy.exists():
            return
        rows = json.loads(self.legacy.read_text())
        if not isinstance(rows, list):
            raise RuntimeError("invalid legacy queue")
        for old in rows:
            # Preserve only metadata; never dispatch old items or copy payloads/results.
            item = {k: old[k] for k in ("approval_id", "host_id", "agent_id", "created_at", "resolved_at", "approval_mode") if k in old}
            aid = item["approval_id"]
            if not isinstance(aid, str) or not aid:
                raise RuntimeError("invalid legacy approval ID")
            status = old.get("status")
            item.update(status="approved" if status in ("approve","approved") else "rejected",
                        execution_state="legacy_unknown" if status in ("approve","approved") else "legacy_closed",
                        command="legacy approval (original history retained)")
            if status == "pending":
                item.update(result={"status":"blocked","error":"legacy approval must be resubmitted"})
            self._insert(db, item)

    @staticmethod
    def _encode(item):
        return json.dumps(item, ensure_ascii=False, separators=(",",":"))

    def _insert(self, db, item):
        db.execute("INSERT INTO approvals VALUES (?,?,?)",
                   (item["approval_id"],item["status"],self._encode(item)))

    def _save(self, db, item):
        db.execute("UPDATE approvals SET status=?,data=? WHERE id=?",
                   (item["status"],self._encode(item),item["approval_id"]))

    @staticmethod
    def _get(db, aid):
        row=db.execute("SELECT data FROM approvals WHERE id=?", (aid,)).fetchone()
        return json.loads(row[0]) if row else None

    @staticmethod
    def _purge_payload(item):
        for key in ("payload","validated_args","resolved"):
            item.pop(key,None)

    def add(self, item):
        item=dict(item)
        item.update(approval_id=uuid.uuid4().hex, created_at=time.time(),
                    status="pending", execution_state="not_started")
        with self.transaction() as db:
            self._insert(db,item)
        return item["approval_id"]

    def list(self, status=None):
        with self.transaction() as db:
            rows=db.execute("SELECT data FROM approvals WHERE status=?",(status,)) if status else db.execute("SELECT data FROM approvals")
            return [json.loads(row[0]) for row in rows]

    def get(self, aid):
        with self.transaction() as db:
            return self._get(db,aid)

    def _resolve(self, db, item, decision, auto=None):
        item.update(status=decision, resolved_at=time.time(),
                    execution_state="claimed" if decision=="approved" else "not_executed")
        if auto:
            item["auto_resolved"]=auto
        if decision=="rejected":
            self._purge_payload(item)
        self._save(db,item)
        return item

    def resolve(self, aid, decision):
        if decision not in ("approved","rejected"):
            raise ValueError("invalid decision")
        with self.transaction() as db:
            item=self._get(db,aid)
            if not item or item["status"]!="pending":
                return None
            if decision=="approved" and item.get("approval_mode")!="strict" and time.time()-item["created_at"]>item.get("timeout",300):
                return None
            return self._resolve(db,item,decision)

    def expire(self, default_timeout=300):
        with self.transaction() as db:
            out=[]
            for row in db.execute("SELECT data FROM approvals WHERE status='pending'").fetchall():
                item=json.loads(row[0])
                if item.get("approval_mode")=="strict":
                    continue
                if time.time()-item["created_at"]>item.get("timeout",default_timeout):
                    auto=item.get("approval_mode")=="optimistic"
                    out.append(self._resolve(db,item,"approved" if auto else "rejected",
                                             "timeout_approve" if auto else "timeout_reject"))
            return out

    def start(self, aid, trigger):
        with self.transaction() as db:
            item=self._get(db,aid)
            if not item or item["status"]!="approved" or item.get("execution_state")!="claimed":
                return None
            if trigger not in ("manual","timeout") or (item.get("auto_resolved")=="timeout_approve")!=(trigger=="timeout"):
                return None
            item.update(execution_state="executing", started_at=time.time())
            self._save(db,item)
            return item

    def finish(self, aid, result):
        with self.transaction() as db:
            item=self._get(db,aid)
            if not item or item.get("execution_state")!="executing":
                return False
            status=result.get("status")
            state=("not_executed" if status=="blocked" else
                   "success" if status=="ok" and result.get("exit_code")==0 else
                   "failed" if status=="ok" and isinstance(result.get("exit_code"),int) else "unknown")
            item.update(execution_state=state, finished_at=time.time(),
                        status="rejected" if status=="blocked" else "approved",
                        result={k:result[k] for k in ("status","exit_code","output","stderr","error","duration_ms","truncated") if k in result})
            self._purge_payload(item)
            self._save(db,item)
            return True
