"""Vault: quarantine files/dirs/registry keys into a per-user txn store with restore/purge."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

from ..core import audit
from ..core.pathguard import assert_safe_path, strip_long_prefix
from ..core.policy import is_protected_registry
from ..core.util import data_dir, ensure_dir, long_path, new_txn_id, now_iso, sys32_path

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_REG_EXE = sys32_path("reg.exe")


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(long_path(path), "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _atomic_write_text(path: Path, text: str) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


class Vault:
    def __init__(self, root: str | os.PathLike | None = None):
        self.root = ensure_dir(Path(root) if root else data_dir() / "Vault")
        self.manifests = ensure_dir(self.root / "manifests")

    # ---- manifest helpers -------------------------------------------------
    def _manifest_path(self, txn_id: str) -> Path:
        return self.manifests / f"{txn_id}.json"

    def load(self, txn_id: str) -> dict:
        p = self._manifest_path(txn_id)
        if not p.exists():
            raise FileNotFoundError(f"未找到事务: {txn_id}")
        return json.loads(p.read_text(encoding="utf-8"))

    def save(self, manifest: dict) -> None:
        _atomic_write_text(self._manifest_path(manifest["txn_id"]),
                           json.dumps(manifest, ensure_ascii=False, indent=2))

    def create_transaction(self, action: str, target: str = "", txn_id: str | None = None) -> str:
        txn_id = txn_id or new_txn_id()
        m = {"schema": 1, "txn_id": txn_id, "action": action, "target": target,
             "created_at": now_iso(), "closed_at": None, "status": "open", "items": []}
        ensure_dir(self.root / txn_id)
        self.save(m)
        audit.record("vault.txn.create", txn_id, "ok", {"action": action, "target": target})
        return txn_id

    def list_transactions(self) -> list[dict]:
        out = []
        for p in sorted(self.manifests.glob("*.json"), reverse=True):
            try:
                m = json.loads(p.read_text(encoding="utf-8"))
                out.append({
                    "txn_id": m.get("txn_id"), "action": m.get("action"),
                    "target": m.get("target"), "created_at": m.get("created_at"),
                    "status": m.get("status"), "items": len(m.get("items", [])),
                })
            except Exception:
                continue
        return out

    def _payload_dir(self, txn_id: str) -> Path:
        return ensure_dir(self.root / txn_id)

    # ---- quarantine -------------------------------------------------------
    def quarantine_path(self, txn_id: str, path: str, note: str = "") -> dict:
        """Move one file/dir into the vault (same-volume rename when possible)."""
        m = self.load(txn_id)
        safe = assert_safe_path(path, must_exist=True, enforce_policy=True)
        idx = len(m["items"]) + 1
        item_id = f"item-{idx:03d}"
        dest = self._payload_dir(txn_id) / item_id
        is_dir = os.path.isdir(safe) and not os.path.islink(safe)
        size = 0
        digest = ""
        if is_dir:
            for r, _ds, fs in os.walk(safe):
                for fn in fs:
                    try:
                        size += os.path.getsize(os.path.join(r, fn))
                    except OSError:
                        pass
        else:
            try:
                size = os.path.getsize(long_path(safe))
                digest = _sha256(safe)
            except OSError:
                pass
        # Same-volume rename is atomic; fall back to shutil.move across volumes.
        try:
            os.rename(long_path(safe), long_path(str(dest)))
        except OSError:
            try:
                shutil.move(safe, str(dest))
            except Exception:
                if dest.exists() and os.path.lexists(long_path(safe)):
                    if dest.is_dir():
                        shutil.rmtree(dest, ignore_errors=True)
                    else:
                        dest.unlink(missing_ok=True)
                raise
        item = {
            "id": item_id, "type": "dir" if is_dir else "file", "original_path": safe,
            "vault_path": os.path.relpath(dest, self.root), "size": size, "sha256": digest,
            "note": note, "moved_at": now_iso(), "restored_at": None,
        }
        m["items"].append(item)
        self.save(m)
        audit.record("vault.quarantine", safe, "ok",
                     {"txn": txn_id, "item": item_id, "size": size, "sha256": digest})
        return item

    def quarantine_registry(self, txn_id: str, key_path: str, note: str = "", view: str = "64") -> dict:
        """Export a registry key into the vault with reg.exe (no shell)."""
        m = self.load(txn_id)
        protected, reason = is_protected_registry(key_path)
        if protected:
            raise PermissionError(f"受保护注册表键，拒绝操作: {key_path} ({reason})")
        idx = len(m["items"]) + 1
        item_id = f"item-{idx:03d}"
        dest = self._payload_dir(txn_id) / f"{item_id}.reg"
        cmd = [_REG_EXE, "export", key_path, str(dest), "/y"]
        if view in ("32", "64"):
            cmd.append(f"/reg:{view}")
        proc = subprocess.run(cmd, capture_output=True, timeout=30, creationflags=_CREATE_NO_WINDOW)
        if proc.returncode != 0 or not dest.exists():
            raise RuntimeError(f"reg export 失败: {proc.stderr.decode('mbcs', 'replace')[:300]}")
        item = {
            "id": item_id, "type": "registry", "original_path": key_path,
            "vault_path": os.path.relpath(dest, self.root), "view": view,
            "size": dest.stat().st_size, "sha256": _sha256(str(dest)), "note": note,
            "moved_at": now_iso(), "restored_at": None,
        }
        m["items"].append(item)
        self.save(m)
        audit.record("vault.quarantine_registry", key_path, "ok", {"txn": txn_id, "item": item_id})
        return item

    def delete_registry(self, txn_id: str, key_path: str, note: str = "", view: str = "64") -> dict:
        """Export then delete a registry key (vault-first)."""
        item = self.quarantine_registry(txn_id, key_path, note=note, view=view)
        cmd = [_REG_EXE, "delete", key_path, "/f"]
        if view in ("32", "64"):
            cmd.append(f"/reg:{view}")
        proc = subprocess.run(cmd, capture_output=True, timeout=30, creationflags=_CREATE_NO_WINDOW)
        item["deleted"] = proc.returncode == 0
        m = self.load(txn_id)
        for i, it in enumerate(m["items"]):
            if it["id"] == item["id"]:
                m["items"][i] = item
        self.save(m)
        audit.record("vault.delete_registry", key_path, "ok" if proc.returncode == 0 else "failed",
                     {"txn": txn_id, "item": item["id"]})
        if proc.returncode != 0:
            raise RuntimeError(f"reg delete 失败: {proc.stderr.decode('mbcs', 'replace')[:300]}")
        return item

    # ---- restore / purge --------------------------------------------------
    def restore(self, txn_id: str) -> dict:
        m = self.load(txn_id)
        restored, errors = 0, []
        for item in reversed(m["items"]):
            if item.get("restored_at"):
                continue
            try:
                if item["type"] == "registry":
                    dest = self.root / item["vault_path"]
                    cmd = [_REG_EXE, "import", str(dest)]
                    if item.get("view") in ("32", "64"):
                        cmd.append(f"/reg:{item['view']}")
                    proc = subprocess.run(cmd, capture_output=True, timeout=30, creationflags=_CREATE_NO_WINDOW)
                    if proc.returncode != 0:
                        raise RuntimeError(proc.stderr.decode("mbcs", "replace")[:300])
                else:
                    original = item["original_path"]
                    if os.path.lexists(long_path(original)):
                        raise FileExistsError(f"目标已存在，拒绝覆盖: {original}")
                    assert_safe_path(original, must_exist=False, enforce_policy=False)
                    os.makedirs(long_path(os.path.dirname(original)), exist_ok=True)
                    src = self.root / item["vault_path"]
                    if not os.path.lexists(long_path(str(src))):
                        raise FileNotFoundError(f"隔离仓文件缺失: {src}")
                    # Prefer atomic same-volume rename, then fall back.
                    try:
                        os.rename(long_path(str(src)), long_path(original))
                    except OSError:
                        shutil.move(str(src), original)
                item["restored_at"] = now_iso()
                restored += 1
                audit.record("vault.restore_item", item["original_path"], "ok",
                             {"txn": txn_id, "item": item["id"]})
            except Exception as exc:
                errors.append(f"{item['id']}: {exc}")
                audit.record("vault.restore_item", item.get("original_path", ""), "failed",
                             {"txn": txn_id, "item": item.get("id"), "error": str(exc)})
        m["status"] = "restored" if not errors else ("partially_restored" if restored else "restore_failed")
        m["closed_at"] = now_iso()
        self.save(m)
        return {"txn_id": txn_id, "restored": restored, "errors": errors, "status": m["status"]}

    def close(self, txn_id: str, status: str = "completed") -> None:
        m = self.load(txn_id)
        m["status"] = status
        m["closed_at"] = now_iso()
        self.save(m)

    def purge(self, older_than_days: int = 30, yes: bool = False) -> dict:
        import datetime as dt
        cutoff = dt.datetime.now().astimezone() - dt.timedelta(days=max(0, older_than_days))
        candidates = []
        for p in sorted(self.manifests.glob("*.json")):
            try:
                m = json.loads(p.read_text(encoding="utf-8"))
                created = dt.datetime.fromisoformat(m.get("created_at", ""))
                if created < cutoff and m.get("status") != "purged":
                    candidates.append(m["txn_id"])
            except Exception:
                continue
        if not yes:
            return {"dry_run": True, "candidates": candidates, "would_delete": len(candidates)}
        purged = 0
        for txn_id in candidates:
            try:
                m = self.load(txn_id)
                shutil.rmtree(self.root / txn_id, ignore_errors=True)
                m["status"] = "purged"
                m["purged_at"] = now_iso()
                # Drop vault_path payload references but keep audit manifest.
                self.save(m)
                audit.record("vault.purge", txn_id, "ok", {"purged_at": m["purged_at"]})
                purged += 1
            except Exception as exc:
                audit.record("vault.purge", txn_id, "failed", {"error": str(exc)})
        return {"dry_run": False, "purged": purged, "candidates": candidates}
