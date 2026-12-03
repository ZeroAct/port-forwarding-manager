"""Which local process holds a TCP port, and stopping it.

Standard library plus tools that ship with the OS:

    linux   /proc/net/tcp{,6} + /proc/<pid>/fd   (fallback: ss -ltnp, then lsof)
    darwin  lsof -iTCP -sTCP:LISTEN, ps for the full command
    win32   netstat -ano, names via OpenProcess (ctypes) or tasklist; taskkill
    other   lsof if it exists

Only listeners that would keep `ssh -L` from binding localhost count: those on
127.0.0.1, ::1 or the wildcard address (0.0.0.0 / ::).
"""
from __future__ import annotations

import csv
import errno
import io
import ipaddress
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import core

NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
TOOL_TIMEOUT = 5      # seconds per external tool call
CACHE_TTL = 1.0       # the UI polls every 2s; one OS query serves bursts of requests
CMD_MAX = 300         # keep full command lines short in the API
GRACE = 3.0           # SIGTERM / taskkill wait before forcing
FORCE_WAIT = 2.0      # SIGKILL / taskkill /F wait before giving up


class PortProcError(Exception):
    """The OS could not be asked (tool missing, failed or timed out)."""


class KillError(Exception):
    def __init__(self, message: str, code: str):
        super().__init__(message)
        self.code = code  # invalid|self|protected|stale|gone|denied|failed|alive|lookup


def platform_key() -> str:
    if sys.platform.startswith("linux"):
        return "linux"
    if sys.platform == "darwin":
        return "darwin"
    if sys.platform == "win32":
        return "win32"
    return "posix"


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

MAX_QUERY_PORTS = 4096  # per /api/ports request; one rule allows 1000

# bind errors that mean "this host has no usable IPv6 loopback", not "port busy"
_NO_V6 = {getattr(errno, n) for n in ("EAFNOSUPPORT", "EADDRNOTAVAIL", "EPROTONOSUPPORT", "EPFNOSUPPORT")
          if hasattr(errno, n)} | {10043, 10046, 10047, 10049}  # Winsock WSAE* equivalents


def _bind_fails(family: int, host: str, port: int) -> bool | None:
    """True if binding host:port fails, False if it works, None if the address
    family is not available here (IPv6 disabled)."""
    try:
        s = socket.socket(family, socket.SOCK_STREAM)
    except OSError:
        return None
    try:
        if family == socket.AF_INET6 and hasattr(socket, "IPV6_V6ONLY"):
            try:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            except OSError:
                pass
        if platform_key() == "linux":
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        return False
    except OSError as e:
        if family == socket.AF_INET6 and (e.errno in _NO_V6 or getattr(e, "winerror", None) in _NO_V6):
            return None
        return True
    finally:
        s.close()


def port_in_use(port: int) -> bool:
    """Bind probe on 127.0.0.1 and ::1, the addresses ssh -L listens on for a
    localhost forward. Busy if either bind fails; an unavailable IPv6 stack is
    ignored. The v6 probe is IPV6_V6ONLY so it never touches IPv4.

    On Linux SO_REUSEADDR is set like ssh does, so TIME_WAIT leftovers (e.g. right
    after killing a server) do not count as busy; a live listener still does.
    Not on Windows, where SO_REUSEADDR would let the bind steal the port."""
    if _bind_fails(socket.AF_INET, "127.0.0.1", port):
        return True
    if not socket.has_ipv6:
        return False
    return bool(_bind_fails(socket.AF_INET6, "::1", port))


_LOOPBACK = {ipaddress.ip_address("127.0.0.1"), ipaddress.ip_address("::1")}


def blocks_localhost(addr: str) -> bool:
    """Would a listener on `addr` keep ssh -L from binding localhost:<port>?"""
    a = addr.strip().strip("[]").split("%")[0]
    if a in ("*", ""):
        return True
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_unspecified or ip in _LOOPBACK


def parse_ports(spec: str, limit: int = MAX_QUERY_PORTS) -> set[int]:
    """'8080,9000-9010' -> {8080, 9000, ..., 9010}. Raises ValueError, also when
    the spec covers more than `limit` ports (each one may cost a bind probe)."""
    out: set[int] = set()
    for tok in (spec or "").split(","):
        tok = tok.strip()
        if not tok:
            continue
        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", tok)
        if not m:
            raise ValueError(f"잘못된 포트 형식: '{tok}'")
        a = int(m.group(1))
        b = int(m.group(2)) if m.group(2) else a
        if not (1 <= a <= b <= 65535):
            raise ValueError(f"잘못된 포트 구간: '{tok}'")
        if b - a + 1 > limit:
            raise ValueError(f"포트가 너무 많습니다 (최대 {limit}개)")
        out.update(range(a, b + 1))
        if len(out) > limit:
            raise ValueError(f"포트가 너무 많습니다 (최대 {limit}개)")
    return out


def _run(cmd: list[str], timeout: float = TOOL_TIMEOUT) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, timeout=timeout,
                              stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
    except FileNotFoundError:
        raise PortProcError(f"{Path(cmd[0]).name}을(를) 찾을 수 없어 PID를 확인할 수 없습니다")
    except subprocess.TimeoutExpired:
        raise PortProcError(f"{Path(cmd[0]).name} 응답 없음 ({timeout:g}초)")
    except OSError as e:
        raise PortProcError(f"{Path(cmd[0]).name} 실행 실패: {e}")


def decode(raw: bytes) -> str:
    """Console tools on Windows write in the OEM code page (cp949 on Korean Windows)."""
    try:
        return raw.decode("oem")
    except LookupError:  # not Windows
        return raw.decode("utf-8", "replace")
    except UnicodeDecodeError:
        return raw.decode("utf-8", "replace")


def _tool(name: str, *fallbacks: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    for f in fallbacks:
        if os.path.isfile(f):
            return f
    return name


def _user(uid: int | None) -> str | None:
    if uid is None:
        return None
    try:
        import pwd
        return pwd.getpwuid(uid).pw_name
    except (ImportError, KeyError):
        return str(uid)


def _entry(port: int, pid: int | None, addr: str, name: str | None = None,
           cmd: str | None = None, user: str | None = None) -> dict:
    return {"port": port, "pid": pid, "name": name or None, "cmd": (cmd or None) and cmd[:CMD_MAX],
            "addr": addr, "user": user}


# --------------------------------------------------------------------------
# Linux: /proc
# --------------------------------------------------------------------------

def _hex_addr(h: str, byteorder: str = sys.byteorder) -> str:
    """/proc/net/tcp prints the address as 32-bit words in host byte order."""
    raw = bytes.fromhex(h)
    if byteorder == "little":
        raw = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
    ip = ipaddress.ip_address(raw)
    if ip.version == 6 and ip.ipv4_mapped:
        return str(ip.ipv4_mapped)
    return str(ip)


def parse_proc_net_tcp(text: str, want: set[int] | None,
                       byteorder: str = sys.byteorder) -> list[tuple[int, str, int, int]]:
    """LISTEN rows of /proc/net/tcp{,6} -> [(port, addr, uid, inode)]."""
    out = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 10 or f[3] != "0A":  # 0A = TCP_LISTEN
            continue
        host, _, port_hex = f[1].partition(":")
        try:
            port = int(port_hex, 16)
            addr = _hex_addr(host, byteorder)
            uid, inode = int(f[7]), int(f[9])
        except ValueError:
            continue
        if (want is None or port in want) and blocks_localhost(addr):
            out.append((port, addr, uid, inode))
    return out


def proc_socket_pids(inodes: set[int], root: str = "/proc") -> dict[int, set[int]]:
    """inode -> pids holding it. Other users' processes are unreadable without
    root and are skipped (their sockets then show up with pid None)."""
    targets = {f"socket:[{i}]": i for i in inodes if i}
    found: dict[int, set[int]] = {}
    if not targets:
        return found
    try:
        pids = [d for d in os.listdir(root) if d.isdigit()]
    except OSError:
        return found
    for d in pids:
        try:
            it = os.scandir(os.path.join(root, d, "fd"))
        except OSError:
            continue
        with it:
            for fd in it:
                try:
                    ino = targets.get(os.readlink(fd.path))
                except OSError:
                    continue
                if ino is not None:
                    found.setdefault(ino, set()).add(int(d))
    return found


def proc_info(pid: int, root: str = "/proc") -> tuple[str | None, str | None]:
    base = os.path.join(root, str(pid))
    name = cmd = None
    try:
        with open(os.path.join(base, "comm"), encoding="utf-8", errors="replace") as f:
            name = f.read().strip() or None
    except OSError:
        pass
    try:
        with open(os.path.join(base, "cmdline"), "rb") as f:
            raw = f.read(CMD_MAX * 4)
        cmd = raw.replace(b"\0", b" ").decode("utf-8", "replace").strip() or None
    except OSError:
        pass
    return name, cmd


def find_linux(want: set[int], root: str = "/proc") -> list[dict]:
    rows = []
    try:
        for fn in ("tcp", "tcp6"):
            p = Path(root, "net", fn)
            if fn == "tcp6" and not p.exists():  # IPv6 disabled
                continue
            rows += parse_proc_net_tcp(p.read_text(encoding="ascii", errors="replace"), want)
    except OSError:
        try:
            return find_ss(want)
        except PortProcError:
            return find_lsof(want)
    holders = proc_socket_pids({r[3] for r in rows}, root)
    out = []
    for port, addr, uid, inode in rows:
        for pid in sorted(holders.get(inode) or [None], key=lambda p: p or 0):
            name, cmd = proc_info(pid, root) if pid else (None, None)
            out.append(_entry(port, pid, addr, name, cmd, _user(uid)))
    return out


_SS_USER = re.compile(r'\("((?:[^"\\]|\\.)*)",pid=(\d+)')


def parse_ss(text: str, want: set[int] | None) -> list[dict]:
    """`ss -Hltnp`: LISTEN 0 128 127.0.0.1:8080 0.0.0.0:* users:(("python3",pid=1,fd=3))"""
    out = []
    for line in text.splitlines():
        f = line.split()
        if len(f) < 5 or f[0] != "LISTEN":
            continue
        addr, _, port = f[3].rpartition(":")
        addr = addr.split("%")[0]
        if not port.isdigit() or (want is not None and int(port) not in want) or not blocks_localhost(addr):
            continue
        users = _SS_USER.findall(line)
        for name, pid in users or [(None, None)]:
            out.append(_entry(int(port), int(pid) if pid else None, addr.strip("[]"), name))
    return out


def find_ss(want: set[int]) -> list[dict]:
    r = _run([_tool("ss", "/usr/sbin/ss", "/sbin/ss"), "-Hltnp"])
    if r.returncode != 0:
        raise PortProcError("ss 실패: " + decode(r.stderr).strip()[:200])
    out = parse_ss(decode(r.stdout), want)
    for e in out:
        if e["pid"]:
            name, e["cmd"] = proc_info(e["pid"])
            e["name"] = name or e["name"]
    return out


# --------------------------------------------------------------------------
# macOS (and other POSIX): lsof
# --------------------------------------------------------------------------

def parse_lsof(text: str, want: set[int] | None) -> list[dict]:
    """`lsof -F pcn` output: one field per line, p=pid, c=command, n=name."""
    out = []
    pid, name = None, None
    for line in text.splitlines():
        if not line:
            continue
        tag, val = line[0], line[1:]
        if tag == "p":
            pid, name = (int(val) if val.isdigit() else None), None
        elif tag == "c":
            name = val
        elif tag == "n":
            val = val.split(" ")[0]
            if "->" in val:  # a connection, not a listener
                continue
            addr, _, port = val.rpartition(":")
            if not port.isdigit() or (want is not None and int(port) not in want) or not blocks_localhost(addr):
                continue
            out.append(_entry(int(port), pid, addr.strip("[]") or "*", name))
    return out


def parse_ps(text: str) -> dict[int, str]:
    """`ps -o pid=,command=` -> {pid: command}"""
    out = {}
    for line in text.splitlines():
        pid, _, cmd = line.strip().partition(" ")
        if pid.isdigit():
            out[int(pid)] = cmd.strip()
    return out


def find_lsof(want: set[int]) -> list[dict]:
    lsof = _tool("lsof", "/usr/sbin/lsof", "/usr/bin/lsof")
    r = _run([lsof, "-nP", "-w", "+c", "0", "-iTCP", "-sTCP:LISTEN", "-Fpcn"])
    # exit 1 with no output just means "nothing found"
    out = parse_lsof(decode(r.stdout), want)
    if r.returncode not in (0, 1) and not out:
        raise PortProcError("lsof 실패: " + decode(r.stderr).strip()[:200])
    pids = sorted({e["pid"] for e in out if e["pid"]})
    if pids:
        try:
            pr = _run([_tool("ps", "/bin/ps"), "-o", "pid=,command=", "-p", ",".join(map(str, pids))])
            cmds = parse_ps(decode(pr.stdout))
        except PortProcError:
            cmds = {}
        for e in out:
            e["cmd"] = (cmds.get(e["pid"]) or "")[:CMD_MAX] or None
    return out


# --------------------------------------------------------------------------
# Windows: netstat + OpenProcess / tasklist
# --------------------------------------------------------------------------

def parse_netstat(text: str, want: set[int] | None) -> list[dict]:
    """`netstat -ano` rows: TCP <local> <foreign> <state> <pid>.

    The state column is localized (LISTENING / ABHÖREN / 수신 대기 ...), so a
    listener is recognised by its foreign port being 0 instead."""
    out = []
    for line in text.splitlines():
        f = line.split()
        if len(f) < 4 or f[0].upper() != "TCP" or not f[-1].isdigit():
            continue
        addr, _, port = f[1].rpartition(":")
        _, _, fport = f[2].rpartition(":")
        if fport != "0" or not port.isdigit():
            continue
        if (want is not None and int(port) not in want) or not blocks_localhost(addr):
            continue
        out.append(_entry(int(port), int(f[-1]), addr.strip("[]").split("%")[0]))
    return out


def parse_tasklist(text: str) -> dict[int, str]:
    """`tasklist /FO CSV /NH` -> {pid: image name}"""
    out = {}
    for row in csv.reader(io.StringIO(text)):
        if len(row) >= 2 and row[1].strip().isdigit():
            out[int(row[1])] = row[0]
    return out


def win_image_paths(pids: set[int]) -> dict[int, str]:
    """Full exe path per pid via QueryFullProcessImageNameW (no process spawn)."""
    import ctypes
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                                               ctypes.POINTER(wintypes.DWORD)]
    k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    out = {}
    for pid in pids:
        h = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            continue
        try:
            buf = ctypes.create_unicode_buffer(32768)
            size = wintypes.DWORD(len(buf))
            if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                out[pid] = buf.value
        finally:
            k32.CloseHandle(h)
    return out


def find_windows(want: set[int]) -> list[dict]:
    root = os.environ.get("SystemRoot", r"C:\Windows")
    r = _run([_tool("netstat", root + r"\System32\NETSTAT.EXE"), "-ano"])
    if r.returncode != 0:
        raise PortProcError("netstat 실패: " + decode(r.stderr or r.stdout).strip()[:200])
    out = parse_netstat(decode(r.stdout), want)
    pids = {e["pid"] for e in out if e["pid"]}
    paths: dict[int, str] = {}
    if pids:
        try:
            paths = win_image_paths(pids)
        except Exception:  # ctypes unavailable / API mismatch: names come from tasklist
            paths = {}
    names = {pid: re.split(r"[\\/]", p)[-1] for pid, p in paths.items()}
    if pids - names.keys():
        try:
            tr = _run([_tool("tasklist", root + r"\System32\tasklist.exe"), "/FO", "CSV", "/NH"])
            names = {**parse_tasklist(decode(tr.stdout)), **names}
        except PortProcError:
            pass
    for e in out:
        e["name"] = names.get(e["pid"]) or WIN_SYSTEM_NAMES.get(e["pid"])
        e["cmd"] = paths.get(e["pid"])
    return out


WIN_SYSTEM_NAMES = {0: "System Idle Process", 4: "System"}


# --------------------------------------------------------------------------
# lookup
# --------------------------------------------------------------------------

BACKENDS = {"linux": find_linux, "darwin": find_lsof, "win32": find_windows, "posix": find_lsof}

_lock = threading.Lock()  # also serializes OS queries so concurrent polls never pile up
_cache: dict = {"key": None, "at": 0.0, "val": None}


def _merge(entries: list[dict]) -> dict[int, list[dict]]:
    """Group by port; one entry per (port, pid) with addresses joined (v4 + v6)."""
    by: dict[tuple, dict] = {}
    for e in entries:
        k = (e["port"], e["pid"], None if e["pid"] else e.get("user"))
        if k in by:
            if e["addr"] not in by[k]["addr"].split(", "):
                by[k]["addr"] += ", " + e["addr"]
        else:
            by[k] = dict(e)
    out: dict[int, list[dict]] = {}
    for e in sorted(by.values(), key=lambda e: (e["port"], e["pid"] is None, e["pid"] or 0)):
        out.setdefault(e["port"], []).append(e)
    return out


def find(ports, fresh: bool = False) -> dict[int, list[dict]]:
    """{port: [owner, ...]} for the given ports that have a listener. One OS query
    covers all ports. Raises PortProcError when the OS cannot be asked."""
    want = {int(p) for p in ports}
    if not want:
        return {}
    key = frozenset(want)
    with _lock:
        if not fresh and _cache["key"] == key and time.monotonic() - _cache["at"] < CACHE_TTL:
            return {p: [dict(e) for e in es] for p, es in _cache["val"].items()}
        val = _merge(BACKENDS[platform_key()](want))
        _cache.update(key=key, at=time.monotonic(), val=val)
        return {p: [dict(e) for e in es] for p, es in val.items()}


def invalidate():
    with _lock:
        _cache.update(key=None, at=0.0, val=None)


def occupancy(ports, skip_probe=frozenset(), fresh: bool = False) -> tuple[dict[int, list[dict]], str | None]:
    """Like find(), but never raises, and ports with no visible owner that still
    fail a bind probe get an owner with pid None (another user's process, or the
    tool is missing). Ports in `skip_probe` (a live tunnel's own ports) are not
    probed so the probe can never race ssh for them."""
    want = {int(p) for p in ports}
    note = None
    try:
        occ = find(want, fresh)
    except PortProcError as e:
        occ, note = {}, str(e)
    for p in sorted(want - occ.keys() - set(skip_probe)):
        if port_in_use(p):
            occ[p] = [_entry(p, None, "127.0.0.1")]
    return occ, note


def owners_of(ports) -> list[dict]:
    """Flat owner list for busy ports (fresh, best effort): ports nobody visible
    holds get pid None so callers can still say "PID unknown"."""
    ports = sorted({int(p) for p in ports})
    try:
        occ = find(ports, fresh=True)
    except PortProcError:
        occ = {}
    out = []
    for p in ports:
        out += occ.get(p) or [_entry(p, None, "127.0.0.1")]
    return out


def describe(owners: list[dict], limit: int = 5) -> str:
    """'8080 (python3, PID 1234), 9000-9002 (PID 확인 불가)'"""
    def label(e):
        if not e["pid"]:
            return "PID 확인 불가"
        return f"{e['name']}, PID {e['pid']}" if e["name"] else f"PID {e['pid']}"
    per_port: dict[int, list[str]] = {}
    for e in owners:
        lb = label(e)
        if lb not in per_port.setdefault(e["port"], []):
            per_port[e["port"]].append(lb)
    groups: dict[str, list[int]] = {}
    for p, labels in per_port.items():
        groups.setdefault(" / ".join(labels), []).append(p)
    parts = [f"{core._fmt_ports(ps)} ({lb})"for lb, ps in sorted(groups.items(), key=lambda g: min(g[1]))]
    extra = f" 외 {len(parts) - limit}곳" if len(parts) > limit else ""
    return ", ".join(parts[:limit]) + extra


# --------------------------------------------------------------------------
# kill
# --------------------------------------------------------------------------

def _int_arg(v, what: str, lo: int, hi: int) -> int:
    if isinstance(v, str) and v.strip().isdigit():
        v = int(v)
    if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
        raise KillError(f"잘못된 {what} 값입니다", "invalid")
    return v


def system_pids() -> set[int]:
    return {0, 4} if platform_key() == "win32" else {1}


def _owner(port: int, pid: int) -> dict | None:
    try:
        occ = find([port], fresh=True)
    except PortProcError as e:
        raise KillError(f"포트 {port}의 프로세스를 확인할 수 없습니다: {e}", "lookup")
    return next((e for e in occ.get(port, []) if e["pid"] == pid), None)


def _alive(pid: int) -> bool:
    if platform_key() == "win32":
        return True  # decided by the port check
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:  # an exited child of ours lingers as a zombie until reaped
        with open(f"/proc/{pid}/stat", "rb") as f:
            return f.read().rsplit(b")", 1)[-1].split()[0] != b"Z"
    except (OSError, IndexError):
        return True


def _holds(port: int, pid: int) -> bool:
    """Fresh answer to "does `pid` still listen on `port`?". Raises KillError
    (code lookup) when the OS cannot be asked: never guess yes or no then."""
    if not _alive(pid):
        return False
    return _owner(port, pid) is not None


def _released(port: int, pid: int, timeout: float) -> bool:
    """Wait up to `timeout` for `pid` to exit or let go of `port`. True only when
    that was seen; False otherwise, including when lookups failed meanwhile.
    False never licenses a force kill by itself: kill() re-checks with _holds()."""
    deadline = time.monotonic() + timeout
    while True:
        time.sleep(0.1)
        if not _alive(pid):
            return True
        try:
            if _owner(port, pid) is None:
                return True
        except KillError:
            pass  # transient; the caller's _holds() decides, and raises if it persists
        if time.monotonic() >= deadline:
            return False


def _signal(pid: int, force: bool, label: str) -> bool:
    """Ask (or force) the process to exit. False = graceful is not possible here."""
    if platform_key() == "win32":
        root = os.environ.get("SystemRoot", r"C:\Windows")
        cmd = [_tool("taskkill", root + r"\System32\taskkill.exe"), "/PID", str(pid)] + (["/F"] if force else [])
        try:
            r = _run(cmd, timeout=10)
        except PortProcError as e:
            raise KillError(str(e), "failed")
        if r.returncode == 0:
            return True
        if r.returncode == 128:
            raise KillError(f"이미 종료된 프로세스입니다: {label}", "gone")
        if not force:  # console apps/services: "can only be terminated forcefully"
            return False
        msg = decode(r.stderr or r.stdout).strip()
        raise KillError(f"종료하지 못했습니다: {label} — {msg[:300] or f'taskkill exit {r.returncode}'}", "failed")
    try:
        os.kill(pid, signal.SIGKILL if force else signal.SIGTERM)
    except ProcessLookupError:
        raise KillError(f"이미 종료된 프로세스입니다: {label}", "gone")
    except PermissionError:
        raise KillError(f"권한이 없어 종료할 수 없습니다: {label} (다른 사용자나 관리자 권한으로 실행된 프로세스)", "denied")
    return True


def kill(port, pid, force: bool = False, protected: dict[int, str] | None = None,
         grace: float = GRACE) -> dict:
    """Stop the process `pid` only if it still listens on `port`.

    Graceful first (SIGTERM / taskkill), forced (SIGKILL / taskkill /F) only if it
    is still there after `grace` seconds, or right away with force=True.

    Right before the force signal, ownership of the port is looked up again: if
    the lookup fails, KillError("lookup") is raised and nothing is forced; if the
    pid no longer holds the port (or has exited) the port counts as released."""
    port = _int_arg(port, "포트", 1, 65535)
    pid = _int_arg(pid, "PID", 1, 2 ** 31 - 1)
    if pid == os.getpid():
        raise KillError("pfm 자신(이 웹 UI)은 여기서 종료할 수 없습니다", "self")
    if pid in system_pids():
        raise KillError(f"시스템 프로세스는 종료할 수 없습니다 (PID {pid})", "protected")
    if protected and pid in protected:
        raise KillError(protected[pid], "protected")
    owner = _owner(port, pid)
    if owner is None:
        raise KillError(f"포트 {port}에서 PID {pid} 프로세스를 찾을 수 없습니다. 새로 고친 뒤 다시 시도하세요.", "stale")
    label = f"{owner['name']} (PID {pid})" if owner["name"] else f"PID {pid}"
    forced = False
    try:
        done = asked = False
        if not force and _signal(pid, False, label):
            asked = True
            done = _released(port, pid, grace)
        if not done:
            # the only gate to a force kill: a successful, fresh ownership check
            done = not _holds(port, pid)
        if not done:
            forced = True
            try:
                _signal(pid, True, label)
            except KillError as e:
                if not (asked and e.code == "gone"):
                    raise
                done = True  # it exited on its own just as the grace period ran out
            if not done and not _released(port, pid, FORCE_WAIT) and _holds(port, pid):
                raise KillError(f"종료 신호를 보냈지만 아직 포트 {port}에서 수신 중입니다: {label}", "alive")
    finally:
        invalidate()
    try:
        still = bool(find([port], fresh=True).get(port))
    except PortProcError:
        still = False
    return {"ok": True, "port": port, "pid": pid, "name": owner["name"], "forced": forced, "stillBusy": still}
