#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Read-only Linux namespace inventory provider for Namespace Inspector.

Primary contract:
  /proc/<pid>/ns/*
  /proc/<pid>/comm
  /proc/<pid>/status
  /proc/<pid>/stat   (PID reuse guard)

Optional selected-namespace relationship inspection uses nsfs ioctls only.
No subprocesses, namespace entry, mutation, or privilege escalation are used.
"""
from __future__ import annotations

import errno
import fcntl
import os
import pwd
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

CURRENT_NS = ("mnt", "pid", "net", "ipc", "uts", "user", "cgroup", "time")
CHILD_NS = ("pid_for_children", "time_for_children")
DISPLAY_NAMES = {
    "mnt": "Mount", "pid": "PID", "net": "Network", "ipc": "IPC",
    "uts": "UTS", "user": "User", "cgroup": "Cgroup", "time": "Time",
}

# linux/nsfs.h: _IO(0xb7, nr) => 0xb700 | nr on Linux generic ioctl encoding.
NS_GET_USERNS = 0xB701
NS_GET_PARENT = 0xB702
NS_GET_NSTYPE = 0xB703

CLONE_TYPE_NAMES = {
    0x00020000: "mnt",
    0x02000000: "cgroup",
    0x04000000: "uts",
    0x08000000: "ipc",
    0x10000000: "user",
    0x20000000: "pid",
    0x40000000: "net",
    0x00000080: "time",
}

_NS_RE = re.compile(r"^([A-Za-z0-9_]+):\[(\d+)\]$")


@dataclass(frozen=True)
class NamespaceRef:
    ns_type: str
    namespace_id: int
    raw_handle: str
    path: str = ""

    @property
    def key(self) -> tuple[str, int]:
        return (self.ns_type, self.namespace_id)


@dataclass
class ProcessRecord:
    pid: int
    process: str
    uid: int
    user: str
    start_time_ticks: int
    namespaces: dict[str, NamespaceRef | None] = field(default_factory=dict)
    child_targets: dict[str, NamespaceRef | None] = field(default_factory=dict)
    field_status: dict[str, str] = field(default_factory=dict)

    @property
    def key(self) -> int:
        return self.pid


@dataclass
class NamespaceRecord:
    ns_type: str
    namespace_id: int
    raw_handle: str
    member_pids: list[int]
    representative_pid: int
    representative_process: str
    representative_uid: int
    representative_user: str
    representative_path: str

    @property
    def key(self) -> tuple[str, int]:
        return (self.ns_type, self.namespace_id)

    @property
    def visible_members(self) -> int:
        return len(self.member_pids)


@dataclass
class NamespaceSnapshot:
    generation: int
    acquired_at: datetime
    processes: list[ProcessRecord]
    namespaces: list[NamespaceRecord]
    pid_entries_seen: int
    processes_collected: int
    inaccessible_processes: int
    vanished_processes: int
    partial_processes: int
    retried: bool = False
    churned_second_pass: bool = False


class NamespaceProvider:
    """Synchronous, injectable procfs namespace collector."""

    def __init__(self, proc_root: str | Path = "/proc", *, churn_fraction: float = 0.05, churn_min: int = 2):
        self.proc_root = Path(proc_root)
        self.churn_fraction = float(churn_fraction)
        self.churn_min = int(churn_min)
        self._generation = 0

    @staticmethod
    def parse_namespace_handle(raw: str, *, path: str = "") -> NamespaceRef | None:
        match = _NS_RE.match(str(raw).strip())
        if not match:
            return None
        return NamespaceRef(match.group(1), int(match.group(2)), str(raw).strip(), path)

    @staticmethod
    def _read_text(path: Path) -> str:
        return path.read_text(encoding="utf-8", errors="replace")

    @staticmethod
    def _read_start_time(stat_text: str) -> int:
        # /proc/PID/stat field 2 may contain spaces/parentheses; split after final ') '.
        close = stat_text.rfind(")")
        if close < 0:
            raise ValueError("malformed /proc/PID/stat")
        rest = stat_text[close + 2:].split()
        # rest starts at field 3, so field 22 is index 19.
        if len(rest) <= 19:
            raise ValueError("short /proc/PID/stat")
        return int(rest[19])

    def _pid_identity(self, pid_dir: Path) -> tuple[str, int, str, int]:
        start = self._read_start_time(self._read_text(pid_dir / "stat"))
        comm = self._read_text(pid_dir / "comm").rstrip("\n")
        status = self._read_text(pid_dir / "status")
        uid = None
        for line in status.splitlines():
            if line.startswith("Uid:"):
                parts = line.split()
                if len(parts) >= 2:
                    uid = int(parts[1])
                break
        if uid is None:
            raise ValueError("Uid field missing from /proc/PID/status")
        try:
            user = pwd.getpwuid(uid).pw_name
        except (KeyError, OSError):
            user = str(uid)
        return comm, uid, user, start

    def _read_ns_link(self, ns_path: Path, ns_type: str) -> tuple[NamespaceRef | None, str]:
        try:
            raw = os.readlink(ns_path)
        except FileNotFoundError:
            return None, "missing"
        except PermissionError:
            return None, "access-denied"
        except OSError as exc:
            return None, f"read-error:{exc.errno or ''}"
        ref = self.parse_namespace_handle(raw, path=str(ns_path))
        if ref is None:
            return None, "malformed"
        # Kernel link target is authoritative for type; keep expected name as field key.
        return ref, "ok"

    def _collect_process(self, pid: int) -> tuple[ProcessRecord | None, str]:
        pid_dir = self.proc_root / str(pid)
        try:
            comm, uid, user, start_before = self._pid_identity(pid_dir)
        except FileNotFoundError:
            return None, "vanished"
        except PermissionError:
            return None, "inaccessible"
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                return None, "vanished"
            if exc.errno in (errno.EACCES, errno.EPERM):
                return None, "inaccessible"
            return None, "partial"
        except Exception:
            return None, "partial"

        namespaces: dict[str, NamespaceRef | None] = {}
        child_targets: dict[str, NamespaceRef | None] = {}
        field_status: dict[str, str] = {}
        partial = False
        ns_dir = pid_dir / "ns"
        try:
            # Explicitly touch directory so hidepid/permission failures are distinguishable.
            with os.scandir(ns_dir):
                pass
        except FileNotFoundError:
            return None, "vanished"
        except PermissionError:
            return None, "inaccessible"
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                return None, "vanished"
            if exc.errno in (errno.EACCES, errno.EPERM):
                return None, "inaccessible"
            return None, "partial"

        for ns_type in CURRENT_NS:
            ref, status = self._read_ns_link(ns_dir / ns_type, ns_type)
            namespaces[ns_type] = ref
            field_status[ns_type] = status
            if status not in {"ok", "missing"}:
                partial = True

        for child in CHILD_NS:
            ref, status = self._read_ns_link(ns_dir / child, child)
            child_targets[child] = ref
            field_status[child] = status
            if status not in {"ok", "missing"}:
                partial = True

        try:
            start_after = self._read_start_time(self._read_text(pid_dir / "stat"))
        except FileNotFoundError:
            return None, "vanished"
        except PermissionError:
            return None, "inaccessible"
        except Exception:
            return None, "partial"
        if start_after != start_before:
            return None, "vanished"  # PID reused during scan; reject mixed identity.

        return ProcessRecord(
            pid=pid, process=comm, uid=uid, user=user,
            start_time_ticks=start_before,
            namespaces=namespaces, child_targets=child_targets,
            field_status=field_status,
        ), ("partial" if partial else "ok")

    def _enumerate_pids(self) -> list[int]:
        try:
            values = []
            for entry in os.scandir(self.proc_root):
                if entry.name.isdigit():
                    values.append(int(entry.name))
            return sorted(values)
        except FileNotFoundError as exc:
            raise RuntimeError(f"procfs is unavailable at {self.proc_root}") from exc

    def _scan_once(self) -> dict[str, Any]:
        pids = self._enumerate_pids()
        processes: list[ProcessRecord] = []
        inaccessible = vanished = partial = 0
        for pid in pids:
            record, state = self._collect_process(pid)
            if state == "inaccessible":
                inaccessible += 1
                continue
            if state == "vanished":
                vanished += 1
                continue
            if record is None:
                partial += 1
                continue
            if state == "partial":
                partial += 1
            processes.append(record)

        by_key: dict[tuple[str, int], dict[str, Any]] = {}
        process_by_pid = {p.pid: p for p in processes}
        for proc in processes:
            for ns_type in CURRENT_NS:
                ref = proc.namespaces.get(ns_type)
                if ref is None:
                    continue
                item = by_key.setdefault(ref.key, {"ref": ref, "members": set()})
                item["members"].add(proc.pid)

        namespaces: list[NamespaceRecord] = []
        for (ns_type, namespace_id), item in by_key.items():
            members = sorted(item["members"])
            if not members:
                continue
            rep_pid = members[0]
            rep = process_by_pid[rep_pid]
            ref: NamespaceRef = item["ref"]
            namespaces.append(NamespaceRecord(
                ns_type=ns_type,
                namespace_id=namespace_id,
                raw_handle=ref.raw_handle,
                member_pids=members,
                representative_pid=rep_pid,
                representative_process=rep.process,
                representative_uid=rep.uid,
                representative_user=rep.user,
                representative_path=str(self.proc_root / str(rep_pid) / "ns" / ns_type),
            ))
        namespaces.sort(key=lambda n: (DISPLAY_NAMES.get(n.ns_type, n.ns_type).lower(), n.namespace_id))
        return {
            "pids": pids,
            "processes": processes,
            "namespaces": namespaces,
            "inaccessible": inaccessible,
            "vanished": vanished,
            "partial": partial,
        }

    def _needs_retry(self, result: dict[str, Any]) -> bool:
        seen = max(1, len(result["pids"]))
        vanished = int(result["vanished"])
        return vanished >= self.churn_min and (vanished / seen) > self.churn_fraction

    def scan(self) -> NamespaceSnapshot:
        self._generation += 1
        generation = self._generation
        first = self._scan_once()
        retried = self._needs_retry(first)
        result = self._scan_once() if retried else first
        return NamespaceSnapshot(
            generation=generation,
            acquired_at=datetime.now().astimezone(),
            processes=result["processes"],
            namespaces=result["namespaces"],
            pid_entries_seen=len(result["pids"]),
            processes_collected=len(result["processes"]),
            inaccessible_processes=int(result["inaccessible"]),
            vanished_processes=int(result["vanished"]),
            partial_processes=int(result["partial"]),
            retried=retried,
            churned_second_pass=(retried and self._needs_retry(result)),
        )

    def members(self, snapshot: NamespaceSnapshot, namespace: NamespaceRecord) -> list[ProcessRecord]:
        wanted = set(namespace.member_pids)
        return sorted((p for p in snapshot.processes if p.pid in wanted), key=lambda p: p.pid)

    def _fd_ref(self, fd: int) -> NamespaceRef:
        inode = int(os.fstat(fd).st_ino)
        ns_type = "unknown"
        try:
            nstype = int(fcntl.ioctl(fd, NS_GET_NSTYPE, 0))
            ns_type = CLONE_TYPE_NAMES.get(nstype, f"type-{nstype:#x}")
        except OSError:
            pass
        raw = f"{ns_type}:[{inode}]"
        return NamespaceRef(ns_type, inode, raw, f"/proc/self/fd/{fd}")

    def _relationship_ioctl(self, fd: int, op: int) -> tuple[NamespaceRef | None, str]:
        try:
            child_fd = int(fcntl.ioctl(fd, op, 0))
        except OSError as exc:
            if exc.errno == errno.EINVAL:
                return None, "not-applicable"
            if exc.errno in (errno.ENOTTY, errno.ENOSYS, errno.EOPNOTSUPP):
                return None, "unavailable"
            if exc.errno in (errno.EPERM, errno.EACCES):
                return None, "access-denied"
            if exc.errno in (errno.ENOENT, errno.ESRCH):
                return None, "vanished"
            return None, f"read-error:{exc.errno or ''}"
        try:
            return self._fd_ref(child_fd), "ok"
        finally:
            os.close(child_fd)

    def relationships(self, namespace: NamespaceRecord) -> dict[str, Any]:
        # Representative PID may have exited; try all currently recorded members until one matches.
        paths = [self.proc_root / str(pid) / "ns" / namespace.ns_type for pid in namespace.member_pids]
        last_state = "vanished"
        fd = None
        for path in paths:
            try:
                candidate = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
            except FileNotFoundError:
                last_state = "vanished"; continue
            except PermissionError:
                last_state = "access-denied"; continue
            except OSError as exc:
                last_state = f"read-error:{exc.errno or ''}"; continue
            try:
                inode = int(os.fstat(candidate).st_ino)
                if inode != namespace.namespace_id:
                    os.close(candidate); continue
            except Exception:
                os.close(candidate); continue
            fd = candidate
            break
        if fd is None:
            return {"parent": None, "parent_status": last_state, "userns": None, "userns_status": last_state}
        try:
            parent, parent_status = self._relationship_ioctl(fd, NS_GET_PARENT)
            userns, userns_status = self._relationship_ioctl(fd, NS_GET_USERNS)
            return {
                "parent": parent, "parent_status": parent_status,
                "userns": userns, "userns_status": userns_status,
            }
        finally:
            os.close(fd)
