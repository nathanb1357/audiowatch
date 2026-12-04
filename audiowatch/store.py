"""
Persistent device state for AudioWatch:
    - Permission levels a user can give a device
    - DeviceRecord: what is remembered about one device between sessions
    - DeviceStore: JSON-file table of records, keyed by MAC address

Knows nothing about IGMP, packets or the registry, so the monitor, the admin command, and the future dashboard can all share it.

The file is the source of truth.
Every change locks the file, re-reads it, applies the change and replaces it atomically, so the monitor and an admin command running in another terminal can't overwrite each other's edits.
"""

import json
import os
import re
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Callable, Iterator
import fcntl


MAX_LABEL_LENGTH = 128  # max device name length
DEFAULT_STATE_FILE = "audiowatch_state.json"
MAC_PATTERN = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


# Available permissions for devices
class Permission(str, Enum):
    UNKNOWN = "unknown"
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


# Raised when the state file can't be read or understood
class StateFileError(Exception):
    pass


# Normalize a MAC address to lowercase aa:bb:cc:dd:ee:ff
def normalize_mac(raw: str) -> str:
    mac = raw.strip().lower().replace("-", ":")
    if not MAC_PATTERN.match(mac):
        raise ValueError(f"'{raw}' is not a MAC address (expected aa:bb:cc:dd:ee:ff)")
    return mac


# Clean up a name typed by an admin (raises ValueError)
def normalize_label(raw: str) -> str:
    label = " ".join(raw.split())
    if not label.isprintable():
        raise ValueError("a name can't contain control characters")
    if len(label) > MAX_LABEL_LENGTH:
        raise ValueError(f"a name can be at most {MAX_LABEL_LENGTH} characters (got {len(label)})")
    return label


# One device the monitor has been told about or has seen
@dataclass(slots=True)
class DeviceRecord:
    mac: str
    label: str = ""
    permission: Permission = Permission.UNKNOWN
    last_ip: str = ""
    first_seen: float | None = None  # None = added by an admin, never seen yet
    last_seen: float | None = None

    def to_dict(self) -> dict:
        return {
            "label": self.label,
            "permission": self.permission.value,
            "last_ip": self.last_ip,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }

    @classmethod
    def from_dict(cls, mac: str, data: dict) -> "DeviceRecord":
        return cls(
            mac=normalize_mac(mac),
            label=str(data.get("label", "")),
            permission=Permission(data.get("permission", Permission.UNKNOWN.value)),
            last_ip=str(data.get("last_ip", "")),
            first_seen=data.get("first_seen"),
            last_seen=data.get("last_seen"),
        )


class DeviceStore:
    def __init__(self, path: str | os.PathLike | None = None) -> None:
        self.path = Path(path) if path else None    # path=None keeps everything in memory only (nothing persists)
        self.records: dict[str, DeviceRecord] = {}  # mac -> record
        self.warnings: list[str] = []               # problems the monitor should report
        self._stamp: tuple | None = None            # identifies the file version last read
        self._sync()


    # -------------------------- READING ------------------------

    # Record for a MAC address, or None if the device isn't known. Does not touch the disk.
    def get(self, mac: str) -> DeviceRecord | None:
        try:
            return self.records.get(normalize_mac(mac))
        except ValueError:
            return None

    # Like get(), but first picks up edits made by other processes.
    def lookup(self, mac: str) -> DeviceRecord | None:
        self.poll()
        return self.get(mac)

    # All records, sorted by label then MAC
    def all(self) -> list[DeviceRecord]:
        return sorted(self.records.values(), key=lambda r: (r.label.lower(), r.mac))

    # Turn what an admin typed (a MAC or a known IP) into a MAC
    def resolve(self, identifier: str) -> str:
        text = identifier.strip()
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", text):
            matches = [r.mac for r in self.records.values() if r.last_ip == text]
            if not matches:
                raise ValueError(f"no known device has IP {text} (use its MAC address instead)")
            if len(matches) > 1:
                raise ValueError(f"{len(matches)} devices have used IP {text}; use a MAC address: {', '.join(matches)}")
            return matches[0]
        return normalize_mac(text)

    # Re-read the file if something else changed it (True if it was reloaded).
    def refresh(self) -> bool:
        return self._sync()

    # refresh() for the monitor's loop
    def poll(self) -> bool:
        try:
            return self.refresh()
        except StateFileError as exc:
            self._warn(exc)
            return False

    # Problems found since the last call (the monitor prints them)
    def take_warnings(self) -> list[str]:
        warnings, self.warnings = self.warnings, []
        return warnings


    # ------------------ CHANGES MADE BY ADMINS -------------------

    # These raise StateFileError / OSError if the change can't be saved.
    # A MAC that isn't in the store yet is added (so devices can be set up before they appear)

    # An empty label clears the name
    def set_label(self, mac: str, label: str) -> DeviceRecord:
        label = normalize_label(label)
        return self._edit(mac, lambda r: setattr(r, "label", label))

    def set_permission(self, mac: str, permission: Permission) -> DeviceRecord:
        permission = Permission(permission)
        return self._edit(mac, lambda r: setattr(r, "permission", permission))

    # Delete everything remembered about a device (False if it wasn't known)
    def forget(self, mac: str) -> bool:
        mac = normalize_mac(mac)
        removed: list[bool] = []
        self._commit(lambda: removed.append(self.records.pop(mac, None) is not None))
        return removed[0]


    # -------------------- CHANGES MADE BY MONITOR ----------------

    # Note that a device was seen.
    def observe(self, mac: str, ip: str, now: float) -> tuple[DeviceRecord, bool]:
        mac = normalize_mac(mac)
        self.poll()

        record = self.records.get(mac)
        if record is not None and not self._write_due(record, ip, now):
            return record, False

        created: list[bool] = []
        try:
            self._commit(lambda: created.append(self._touch(mac, ip, now)))
        except (StateFileError, OSError) as exc:
            self._warn(exc)
            if not created:
                created.append(self._touch(mac, ip, now))
        return self.records[mac], created[0]


    # ------------------------- INTERNALS -------------------------

    # Is it worth saving this sighting to disk?
    def _write_due(self, record: DeviceRecord, ip: str, now: float) -> bool:
        if record.first_seen is None or record.last_seen is None:
            return True
        if ip and ip != record.last_ip:
            return True
        return now - record.last_seen >= 10.0

    # Update (or create) a record in memory. Returns True if it was created
    def _touch(self, mac: str, ip: str, now: float) -> bool:
        record = self.records.get(mac)
        created = record is None
        if record is None:
            record = self.records[mac] = DeviceRecord(mac)
        if ip:
            record.last_ip = ip
        record.first_seen = now if record.first_seen is None else min(record.first_seen, now)
        record.last_seen = now if record.last_seen is None else max(record.last_seen, now)
        return created

    # Apply an admin edit to one record (creating it if needed) and save
    def _edit(self, mac: str, edit: Callable[[DeviceRecord], None]) -> DeviceRecord:
        mac = normalize_mac(mac)

        def change() -> None:
            edit(self.records.setdefault(mac, DeviceRecord(mac)))
        self._commit(change)
        return self.records[mac]

    def _warn(self, exc: Exception) -> None:
        self.warnings.append(f"device state not saved: {exc}")

    # Lock the file, load the latest copy, apply the change, save it
    def _commit(self, change: Callable[[], None]) -> None:
        with self._locked():
            self._sync(force=True)
            change()
            self._write()

    @contextmanager
    def _locked(self) -> Iterator[None]:
        if self.path is None or fcntl is None:
            yield
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = self.path.with_name(self.path.name + ".lock")
        with open(lock_path, "a") as lock:
            _give_to_sudo_user(lock_path)
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)

    # Version of the file on disk (None if there isn't one)
    def _file_stamp(self) -> tuple | None:
        if self.path is None:
            return None
        try:
            st = self.path.stat()
        except (FileNotFoundError, NotADirectoryError):
            return None
        return (st.st_mtime_ns, st.st_size, st.st_ino)

    # Load the file into memory if it changed since the last read (or if forced).
    # If the file is unreadable, the records already in memory are kept
    def _sync(self, force: bool = False) -> bool:
        if self.path is None:
            return False
        stamp = self._file_stamp()
        if not force and stamp == self._stamp:
            return False
        self._stamp = stamp  # even on failure, so a bad file is only reported once
        if stamp is None:
            self.records = {}
            return True
        self.records = self._read()
        return True

    def _read(self) -> dict[str, DeviceRecord]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return {normalize_mac(mac): DeviceRecord.from_dict(mac, fields) for mac, fields in data["devices"].items()}
        except StateFileError:
            raise
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            raise StateFileError(f"cannot read {self.path}: {exc!r}. Fix or move the file; AudioWatch will not overwrite it") from exc

    # Save atomically: a crash mid-write leaves the old file intact
    def _write(self) -> None:
        if self.path is None:
            return
        data = {"devices": {r.mac: r.to_dict() for r in self.all()}}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=f".{self.path.name}.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, sort_keys=True)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o644)
            _give_to_sudo_user(tmp)
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            raise
        self._stamp = self._file_stamp()


# AudioWatch runs under sudo, so files it creates would be root-only and the admin
# command (run without sudo) couldn't edit them. Hand them to the user who ran sudo.
def _give_to_sudo_user(path: str | os.PathLike) -> None:
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if uid and gid and hasattr(os, "geteuid") and os.geteuid() == 0:
        try:
            os.chown(path, int(uid), int(gid))
        except (OSError, ValueError):
            pass
