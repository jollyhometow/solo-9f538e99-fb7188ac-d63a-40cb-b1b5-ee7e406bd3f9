"""Domain services: atomic registration, revocation and download gating."""

from __future__ import annotations

import contextlib
import csv
import hashlib
import os
import sqlite3
import tempfile

from flask import current_app

from . import db

try:  # POSIX advisory locks; the deployed container is Linux.
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback, best effort
    fcntl = None  # type: ignore[assignment]

KINDS = ("raw", "cleaned", "summary")
KIND_LABELS = {"raw": "原始测量", "cleaned": "清洗表", "summary": "批次汇总"}
_CHUNK = 1024 * 1024


class ServiceError(Exception):
    """User-facing validation / state error (HTTP 400 style)."""


# ---------------------------------------------------------------------------
# Working-directory locks
#
# Every upload owns the lock on its own staging file descriptor for the whole
# lifetime of the request (staging write -> validation -> promotion -> COMMIT).
# The startup sweep only removes a candidate when it can acquire that lock
# exclusively, which proves the owning request/process is gone.  A short-lived
# shared-lock guard around staging-file *creation* closes the tiny window
# between mkstemp() and flock(), during which a sweep could otherwise observe
# an un-owned file.
# ---------------------------------------------------------------------------

def _maintenance_lock_path(staging_dir: str) -> str:
    return os.path.join(
        os.path.dirname(os.path.abspath(staging_dir)), ".maintenance.lock"
    )


@contextlib.contextmanager
def _creation_guard(staging_dir: str):
    """Shared lock: uploaders may create staging files concurrently."""
    if fcntl is None:
        yield
        return
    path = _maintenance_lock_path(staging_dir)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


@contextlib.contextmanager
def _sweep_guard(staging_dir: str):
    """Exclusive lock held while scanning staging: no new file may be created
    behind the sweep's back.  Slow uploads already own their own per-file
    locks and are not blocked by this guard."""
    if fcntl is None:
        yield
        return
    path = _maintenance_lock_path(staging_dir)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _acquire_upload_lock(fd: int) -> None:
    """Mark this upload as live.  Never blocks: we just created the file."""
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _try_acquire_sweep_lock(fd: int) -> bool:
    """True iff no live owner holds the file (safe to delete)."""
    if fcntl is None:
        return True
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except BlockingIOError:
        return False
    except OSError:
        # Filesystems without flock support: fail closed (do not delete).
        current_app.logger.warning("无法获取清理锁，跳过候选文件", exc_info=True)
        return False


def _same_file(fd: int, path: str) -> bool:
    """Guard against deleting a path that was renamed/replaced since open."""
    try:
        opened = os.fstat(fd)
        current = os.stat(path)
    except OSError:
        return False
    return (opened.st_dev, opened.st_ino) == (current.st_dev, current.st_ino)


def _unlink_if_owned(path: str, lock_fd: int | None) -> bool:
    """Remove *path* only if it is still the object we hold locked.

    Ownership is proven by the exclusive flock we keep on *lock_fd* from
    staging through COMMIT, not by inode number alone (the kernel can recycle
    inode numbers after an unlink).  A second open+flock in this process would
    deadlock against ourselves, so we re-use the held descriptor and compare
    its identity with the current directory entry.
    """
    if lock_fd is None:
        return False
    try:
        held = os.fstat(lock_fd)
        current = os.stat(path)
    except OSError:
        return False
    # nlink == 0 means our inode was already unlinked/replaced under this path.
    if held.st_nlink == 0:
        return False
    if (held.st_dev, held.st_ino) != (current.st_dev, current.st_ino):
        return False
    try:
        os.unlink(path)
        return True
    except FileNotFoundError:
        return False
    except OSError:
        current_app.logger.exception("清理未提交对象失败: %s", path)
        return False


def validate_csv(path: str) -> None:
    """Reject anything that is not a well-formed, non-empty CSV file."""
    try:
        with open(path, "r", encoding="utf-8-sig", newline="") as fh:
            text = fh.read()
    except UnicodeDecodeError as exc:
        raise ServiceError("文件不是有效的 UTF-8 编码 CSV") from exc
    except OSError as exc:
        raise ServiceError(f"文件读取失败：{exc}") from exc

    if not text.strip():
        raise ServiceError("CSV 文件为空")

    # csv.reader silently skips blank lines, so detect them on the raw text.
    raw_lines = text.splitlines()
    for line_no, line in enumerate(raw_lines, start=1):
        if not line.strip():
            raise ServiceError(f"第 {line_no} 行为空行，CSV 不允许空行")

    try:
        rows = list(csv.reader(raw_lines))
    except csv.Error as exc:
        raise ServiceError(f"CSV 解析失败：{exc}") from exc

    header = [cell.strip() for cell in rows[0]]
    if not any(header):
        raise ServiceError("CSV 缺少表头行")
    if len(rows) < 2 or not any(
        any(cell.strip() for cell in row) for row in rows[1:]
    ):
        raise ServiceError("CSV 只有表头，没有数据行")
    width = len(rows[0])
    if width == 0:
        raise ServiceError("CSV 表头没有列")
    for idx, row in enumerate(rows[1:], start=2):
        if len(row) != width:
            raise ServiceError(
                f"第 {idx} 行列数为 {len(row)}，与表头列数 {width} 不一致"
            )
        if not any(cell.strip() for cell in row):
            raise ServiceError(f"第 {idx} 行为空行")


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

def _normalise_parent_ids(raw: str) -> list[str]:
    ids = [token.strip() for token in raw.replace(",", " ").split()]
    # Preserve order, remove duplicates.
    seen: set[str] = set()
    ordered: list[str] = []
    for pid in ids:
        if pid and pid not in seen:
            seen.add(pid)
            ordered.append(pid)
    return ordered


def register_file(file_storage, kind: str, parent_ids_raw: str) -> str:
    """Validate, persist and register an upload as one atomic operation.

    The bytes first land in a private, *locked* staging file.  Only after the
    CSV content is validated and every declared parent is confirmed available
    do we rename the file into the object store and commit the database
    transaction.  Any failure rolls the database back and removes only the
    bytes this request actually promoted (matched by inode), so a late or
    failed cleanup can never delete another request's staging file or a
    registered object that reused the same ID.
    """
    if kind not in KINDS:
        raise ServiceError("文件类型无效")
    if file_storage is None or not file_storage.filename:
        raise ServiceError("请选择要上传的文件")
    filename = os.path.basename(file_storage.filename)
    if not filename.lower().endswith(".csv"):
        raise ServiceError("只接受 .csv 文件")

    parent_ids = _normalise_parent_ids(parent_ids_raw or "")
    if kind == "raw":
        if parent_ids:
            raise ServiceError("原始测量文件没有父文件，请勿填写父文件 ID")
    elif not parent_ids:
        raise ServiceError(f"{KIND_LABELS[kind]}必须登记至少一个父文件 ID")

    staging_dir = current_app.config["STAGING_DIR"]
    storage_dir = current_app.config["STORAGE_DIR"]
    os.makedirs(staging_dir, exist_ok=True)
    os.makedirs(storage_dir, exist_ok=True)

    tmp_path: str | None = None
    final_path: str | None = None
    lock_fd: int | None = None
    committed = False
    digest = hashlib.sha256()
    size = 0
    # Take the per-file upload lock *while* the file is being created so a
    # concurrent startup sweep can never mistake it for abandoned debris.
    with _creation_guard(staging_dir):
        fd, tmp_path = tempfile.mkstemp(dir=staging_dir, prefix=".upload-")
        try:
            _acquire_upload_lock(fd)
        except OSError:
            os.close(fd)
            os.unlink(tmp_path)
            raise
        # Keep a duplicate descriptor holding the *same* open file description
        # (flock travels with the description, and closing a dup does not
        # release it while another dup stays open).  The writer below may
        # close its fd after the stream is drained; lock_fd keeps the lock
        # alive continuously through validation, rename and COMMIT.
        try:
            lock_fd = os.dup(fd)
        except OSError:
            os.close(fd)
            os.unlink(tmp_path)
            raise
    try:
        with os.fdopen(fd, "wb") as out:
            while True:
                chunk = file_storage.stream.read(_CHUNK)
                if not chunk:
                    break
                size += len(chunk)
                digest.update(chunk)
                out.write(chunk)
        if size == 0:
            raise ServiceError("上传的文件为空")
        validate_csv(tmp_path)

        conn = db.get_db()
        conn.execute("BEGIN IMMEDIATE")
        try:
            # Parent check happens inside the write lock: a concurrent revoke
            # cannot interleave between the check and the registration.
            for pid in parent_ids:
                prow = db.get_file(conn, pid)
                if prow is None:
                    raise ServiceError(
                        f"父文件 {pid} 不存在，提交时父项必须可用"
                    )
                if prow["revoked"]:
                    raise ServiceError(
                        f"父文件 {pid} 已被撤销，不能作为依赖登记"
                    )
                if not db.object_present(prow):
                    raise ServiceError(
                        f"父文件 {pid} 的存储对象缺失，提交时父项必须可用"
                    )
                blocker, _, _ = db.find_blocking_ancestor(conn, pid)
                if blocker is not None:
                    raise ServiceError(
                        f"父文件 {pid} 因祖先 {blocker} 不可用，"
                        "不能作为依赖登记"
                    )

            file_id = db.next_file_id(conn, kind)
            stored_name = f"{file_id}.csv"
            final_path = os.path.join(storage_dir, stored_name)
            os.rename(tmp_path, final_path)  # atomic within the volume
            tmp_path = None

            conn.execute(
                """
                INSERT INTO files
                    (id, kind, filename, content_sha256, size_bytes, stored_name)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    file_id,
                    kind,
                    filename,
                    digest.hexdigest(),
                    size,
                    stored_name,
                ),
            )
            for position, pid in enumerate(parent_ids):
                conn.execute(
                    "INSERT INTO dependencies(child_id, parent_id, position) "
                    "VALUES (?, ?, ?)",
                    (file_id, pid, position),
                )
            conn.execute(
                "INSERT INTO audit_events(file_id, action, detail) "
                "VALUES (?, 'upload', ?)",
                (file_id, f"kind={kind}; parents={','.join(parent_ids) or '-'}"),
            )
            conn.execute("COMMIT")
            committed = True
        except Exception:
            conn.execute("ROLLBACK")
            raise
        return file_id
    except sqlite3.Error as exc:
        raise ServiceError(f"数据库登记失败：{exc}") from exc
    finally:
        # Cleanup must happen while lock_fd (and thus our ownership proof) is
        # still open, then the descriptor is released last.
        try:
            # Staging leftovers are ours: private, unpredictable mkstemp name.
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    current_app.logger.exception("清理暂存文件失败: %s", tmp_path)
            # A promoted-but-uncommitted object may be removed only while we
            # still hold its exclusive lock.  If another request has taken
            # over the path, its lock blocks us and the object is preserved.
            if not committed and final_path is not None:
                if not _unlink_if_owned(final_path, lock_fd):
                    if os.path.exists(final_path):
                        current_app.logger.warning(
                            "保留非本请求发布的对象，跳过清理: %s", final_path
                        )
        finally:
            if lock_fd is not None:
                os.close(lock_fd)


# ---------------------------------------------------------------------------
# Revocation
# ---------------------------------------------------------------------------

def revoke_file(file_id: str, reason: str) -> dict:
    """Revoke one file.  All transitive descendants stop downloading
    immediately because availability is recomputed from the revoke flag."""
    reason = (reason or "").strip()
    if not reason:
        raise ServiceError("请填写撤销原因")

    conn = db.get_db()
    conn.execute("BEGIN IMMEDIATE")
    already_revoked = False
    try:
        row = db.get_file(conn, file_id)
        if row is None:
            raise ServiceError(f"文件 {file_id} 不存在")
        if row["revoked"]:
            already_revoked = True
        else:
            conn.execute(
                "UPDATE files SET revoked = 1, "
                "revoked_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), "
                "revoke_reason = ? WHERE id = ?",
                (reason, file_id),
            )
            conn.execute(
                "INSERT INTO audit_events(file_id, action, detail) "
                "VALUES (?, 'revoke', ?)",
                (file_id, reason),
            )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise

    chains = [
        dict(r)
        for r in db.descendant_chains(conn, file_id)
        if r["descendant_id"] != file_id
    ]
    affected = sorted({r["descendant_id"] for r in chains})
    return {
        "file_id": file_id,
        "already_revoked": already_revoked,
        "affected": affected,
        "chains": chains,
    }


# ---------------------------------------------------------------------------
# Startup sweep: staging leftovers + orphaned object-store files
# ---------------------------------------------------------------------------

def sweep_working_dirs() -> None:
    """Remove debris left by *exited* processes, never live uploads.

    Staging: a ``.upload-*`` file is removed only when the sweep can take its
    exclusive flock, i.e. no request in any process still owns it.  A slow
    upload holds its own lock from creation to COMMIT and is therefore always
    skipped.  Staging files of a process that died are unlocked and are swept
    on the next startup.

    Object store: entries are deleted only when they are not named by any
    registered row *and* the sweep can take their exclusive lock.  A live
    upload that has renamed its object but not yet committed owns the lock
    (the lock travels with the inode across rename), so the startup sweep of a
    second process sharing the volume cannot delete it.  Registered objects are
    never deleted, even if a cleanup elsewhere failed.
    """
    storage_dir = current_app.config["STORAGE_DIR"]
    staging_dir = current_app.config["STAGING_DIR"]
    for directory in (staging_dir, storage_dir):
        os.makedirs(directory, exist_ok=True)

    with _sweep_guard(staging_dir):
        for entry in os.listdir(staging_dir):
            if not entry.startswith(".upload-"):
                continue
            path = os.path.join(staging_dir, entry)
            _sweep_file(path, require_unregistered=False)

    conn = db.get_db()
    registered = {
        r["stored_name"] for r in conn.execute("SELECT stored_name FROM files")
    }
    for entry in os.listdir(storage_dir):
        if entry in registered:
            continue
        path = os.path.join(storage_dir, entry)
        if _sweep_file(path, require_unregistered=True):
            current_app.logger.warning("启动清理未登记的孤立文件: %s", entry)


def _sweep_file(path: str, *, require_unregistered: bool) -> bool:
    """Delete *path* iff no live owner holds it.  Returns True when removed."""
    try:
        fd = os.open(path, os.O_RDONLY)
    except FileNotFoundError:
        return False
    except OSError:
        current_app.logger.exception("清理残留失败（无法打开）: %s", path)
        return False
    try:
        if not _same_file(fd, path):
            return False  # renamed/replaced between listdir and open
        if fcntl is not None:
            if not _try_acquire_sweep_lock(fd):
                # A live upload owns this inode; leave it alone.
                return False
        if require_unregistered:
            conn = db.get_db()
            entry = os.path.basename(path)
            if conn.execute(
                "SELECT 1 FROM files WHERE stored_name = ?", (entry,)
            ).fetchone() is not None:
                return False  # became registered after listing
        try:
            os.unlink(path)
            return True
        except FileNotFoundError:
            return False
        except OSError:
            current_app.logger.exception("清理残留失败: %s", path)
            return False
    finally:
        os.close(fd)
