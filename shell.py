"""A local PTY that runs this app's ssh for one host, bridged to the browser.

The browser speaks WebSocket. Bytes from xterm.js go to the PTY, and the PTY's
output goes back as binary frames. Resize is a small JSON text frame.

The PTY stays up when the browser disconnects. A later connection for the same
host is given the saved output and then live output. The process is closed
only by an explicit stop message, a different host replacing it is not done
here (the page sends stop), or close_all() when the server exits.
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import os
import socket
import subprocess
import sys
import threading

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_FRAME = 1_000_000
SCROLL = 512_000

_by_alias: dict[str, "HostShell"] = {}
_sessions_lock = threading.Lock()


def close_all():
    with _sessions_lock:
        items = list(_by_alias.values())
        _by_alias.clear()
    for s in items:
        s.kill()


def session_for(alias: str, argv: list[str]) -> "HostShell":
    with _sessions_lock:
        cur = _by_alias.get(alias)
        if cur is not None and cur.dead.is_set():
            _by_alias.pop(alias, None)
            cur = None
        if cur is None:
            cur = HostShell(alias, argv)
            cur.start()
            _by_alias[alias] = cur
        return cur


class LocalPty:
    """A real pseudo-terminal. Windows uses ConPTY; other systems use pty."""

    def __init__(self, argv: list[str], cols: int, rows: int):
        self.argv = argv
        self._closed = False
        self._lock = threading.Lock()
        cols, rows = _size(cols, rows)
        if sys.platform == "win32":
            self._spawn_windows(cols, rows)
        else:
            self._spawn_posix(cols, rows)

    def write(self, data: bytes):
        if not data or self._closed:
            return
        with self._lock:
            if self._closed:
                return
            if sys.platform == "win32":
                self._win_write(data)
            else:
                os.write(self._master, data)

    def read(self, n: int = 65536) -> bytes:
        if sys.platform == "win32":
            return self._win_read(n)
        try:
            return os.read(self._master, n)
        except OSError:
            return b""

    def resize(self, cols: int, rows: int):
        cols, rows = _size(cols, rows)
        with self._lock:
            if self._closed:
                return
            if sys.platform == "win32":
                self._k.ResizePseudoConsole(self._hpc, rows << 16 | (cols & 0xFFFF))
            else:
                import fcntl
                import struct
                import termios
                fcntl.ioctl(self._master, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if sys.platform == "win32":
                try:
                    self._k.ClosePseudoConsole(self._hpc)
                except Exception:
                    pass
                try:
                    self._k.CancelIoEx(self._out_read, None)
                except Exception:
                    pass
            else:
                import signal
                try:
                    os.killpg(self._proc_p.pid, signal.SIGHUP)
                except OSError:
                    pass
                try:
                    os.close(self._master)
                except OSError:
                    pass

    def finish(self):
        self.close()
        if sys.platform == "win32":
            self._win_reap()
        else:
            try:
                self._proc_p.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                self._proc_p.kill()

    def poll(self) -> int | None:
        if sys.platform == "win32":
            from ctypes import wintypes
            code = wintypes.DWORD()
            if not self._k.GetExitCodeProcess(self._proc, ctypes.byref(code)):
                return None
            if code.value == 259:
                return None
            return int(code.value)
        return self._proc_p.poll()

    # -- windows -------------------------------------------------------
    def _spawn_windows(self, cols: int, rows: int):
        import ctypes
        from ctypes import wintypes

        k = ctypes.WinDLL("kernel32", use_last_error=True)
        self._k = k

        class COORD(ctypes.Structure):
            _fields_ = [("X", ctypes.c_short), ("Y", ctypes.c_short)]

        class STARTUPINFOW(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD), ("lpReserved", wintypes.LPWSTR),
                ("lpDesktop", wintypes.LPWSTR), ("lpTitle", wintypes.LPWSTR),
                ("dwX", wintypes.DWORD), ("dwY", wintypes.DWORD),
                ("dwXSize", wintypes.DWORD), ("dwYSize", wintypes.DWORD),
                ("dwXCountChars", wintypes.DWORD), ("dwYCountChars", wintypes.DWORD),
                ("dwFillAttribute", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
                ("wShowWindow", wintypes.WORD), ("cbReserved2", wintypes.WORD),
                ("lpReserved2", ctypes.c_void_p),
                ("hStdInput", wintypes.HANDLE), ("hStdOutput", wintypes.HANDLE),
                ("hStdError", wintypes.HANDLE),
            ]

        class STARTUPINFOEXW(ctypes.Structure):
            _fields_ = [("StartupInfo", STARTUPINFOW), ("lpAttributeList", ctypes.c_void_p)]

        class PROCESS_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("hProcess", wintypes.HANDLE), ("hThread", wintypes.HANDLE),
                ("dwProcessId", wintypes.DWORD), ("dwThreadId", wintypes.DWORD),
            ]

        HANDLE = wintypes.HANDLE
        for fn, args, rest in (
            ("CreatePipe", [ctypes.POINTER(HANDLE), ctypes.POINTER(HANDLE), ctypes.c_void_p, wintypes.DWORD], wintypes.BOOL),
            ("CreatePseudoConsole", [wintypes.DWORD, HANDLE, HANDLE, wintypes.DWORD, ctypes.POINTER(HANDLE)], ctypes.c_long),
            ("ResizePseudoConsole", [HANDLE, wintypes.DWORD], ctypes.c_long),
            ("ClosePseudoConsole", [HANDLE], None),
            ("InitializeProcThreadAttributeList", [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.c_size_t)], wintypes.BOOL),
            ("UpdateProcThreadAttribute", [ctypes.c_void_p, wintypes.DWORD, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p], wintypes.BOOL),
            ("DeleteProcThreadAttributeList", [ctypes.c_void_p], None),
            ("CreateProcessW", [wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR, ctypes.POINTER(STARTUPINFOEXW), ctypes.POINTER(PROCESS_INFORMATION)], wintypes.BOOL),
            ("ReadFile", [HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p], wintypes.BOOL),
            ("WriteFile", [HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p], wintypes.BOOL),
            ("CloseHandle", [HANDLE], wintypes.BOOL),
            ("TerminateProcess", [HANDLE, wintypes.UINT], wintypes.BOOL),
            ("GetExitCodeProcess", [HANDLE, ctypes.POINTER(wintypes.DWORD)], wintypes.BOOL),
            ("WaitForSingleObject", [HANDLE, wintypes.DWORD], wintypes.DWORD),
            ("CancelIoEx", [HANDLE, ctypes.c_void_p], wintypes.BOOL),
        ):
            f = getattr(k, fn)
            f.argtypes = args
            f.restype = rest

        def pipe():
            r, w = HANDLE(), HANDLE()
            if not k.CreatePipe(ctypes.byref(r), ctypes.byref(w), None, 0):
                raise ctypes.WinError(ctypes.get_last_error())
            return r, w

        in_read, in_write = pipe()
        out_read, out_write = pipe()
        hpc = HANDLE()
        # COORD is two shorts: columns in the low word, rows in the high word.
        hr = k.CreatePseudoConsole(rows << 16 | (cols & 0xFFFF), in_read, out_write, 0, ctypes.byref(hpc))
        k.CloseHandle(in_read)
        k.CloseHandle(out_write)
        if hr != 0:
            k.CloseHandle(in_write)
            k.CloseHandle(out_read)
            raise OSError(f"CreatePseudoConsole failed ({hr:#x})")

        size = ctypes.c_size_t(0)
        k.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
        if size.value <= 0:
            k.ClosePseudoConsole(hpc)
            k.CloseHandle(in_write)
            k.CloseHandle(out_read)
            raise OSError("InitializeProcThreadAttributeList failed")
        attr = ctypes.create_string_buffer(size.value)
        attr_p = ctypes.cast(attr, ctypes.c_void_p)
        if not k.InitializeProcThreadAttributeList(attr_p, 1, 0, ctypes.byref(size)):
            err = ctypes.get_last_error()
            k.ClosePseudoConsole(hpc)
            k.CloseHandle(in_write)
            k.CloseHandle(out_read)
            raise ctypes.WinError(err)
        if not k.UpdateProcThreadAttribute(attr_p, 0, 0x00020016, hpc, ctypes.sizeof(HANDLE), None, None):
            err = ctypes.get_last_error()
            k.DeleteProcThreadAttributeList(attr_p)
            k.ClosePseudoConsole(hpc)
            k.CloseHandle(in_write)
            k.CloseHandle(out_read)
            raise ctypes.WinError(err)

        si = STARTUPINFOEXW()
        si.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEXW)
        # Null standard handles make the child open its own console (CONIN$/CONOUT$),
        # which is this pseudoconsole. Otherwise it inherits the server's pipes and
        # the terminal never sees what the program prints.
        si.StartupInfo.dwFlags = 0x00000100  # STARTF_USESTDHANDLES
        si.StartupInfo.hStdInput = None
        si.StartupInfo.hStdOutput = None
        si.StartupInfo.hStdError = None
        si.lpAttributeList = attr_p
        pi = PROCESS_INFORMATION()
        cmd = ctypes.create_unicode_buffer(subprocess.list2cmdline(self.argv))
        EXTENDED = 0x00080000
        ok = k.CreateProcessW(None, cmd, None, None, False, EXTENDED, None, None, ctypes.byref(si), ctypes.byref(pi))
        err = ctypes.get_last_error()
        k.DeleteProcThreadAttributeList(attr_p)
        if not ok:
            k.ClosePseudoConsole(hpc)
            k.CloseHandle(in_write)
            k.CloseHandle(out_read)
            raise ctypes.WinError(err)
        k.CloseHandle(pi.hThread)
        self._hpc = hpc
        self._in_write = in_write
        self._out_read = out_read
        self._proc = pi.hProcess
        self._buf = ctypes.create_string_buffer(65536)

    def _win_write(self, data: bytes):
        k = self._k
        from ctypes import wintypes
        offset = 0
        while offset < len(data):
            n = wintypes.DWORD()
            chunk = data[offset:offset + 65536]
            buf = ctypes.create_string_buffer(chunk)
            if not k.WriteFile(self._in_write, ctypes.cast(buf, ctypes.c_void_p), len(chunk), ctypes.byref(n), None):
                return
            offset += n.value or len(chunk)

    def _win_read(self, n: int) -> bytes:
        from ctypes import wintypes
        got = wintypes.DWORD()
        ok = self._k.ReadFile(self._out_read, ctypes.cast(self._buf, ctypes.c_void_p), min(n, 65536), ctypes.byref(got), None)
        if not ok or got.value == 0:
            return b""
        return self._buf.raw[:got.value]

    def _win_reap(self):
        k = self._k
        from ctypes import wintypes
        k.WaitForSingleObject(self._proc, 1500)
        code = wintypes.DWORD()
        if k.GetExitCodeProcess(self._proc, ctypes.byref(code)) and code.value == 259:
            k.TerminateProcess(self._proc, 1)
        for h in (self._in_write, self._out_read, self._proc):
            try:
                k.CloseHandle(h)
            except Exception:
                pass

    def _spawn_posix(self, cols: int, rows: int):
        import fcntl
        import pty
        import struct
        import termios
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        self._proc_p = subprocess.Popen(
            self.argv, stdin=slave, stdout=slave, stderr=slave,
            start_new_session=True, close_fds=True)
        os.close(slave)
        self._master = master


def _size(cols, rows) -> tuple[int, int]:
    try:
        cols, rows = int(cols), int(rows)
    except (TypeError, ValueError):
        return 80, 24
    return max(2, min(cols, 500)), max(1, min(rows, 200))


class _Client:
    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.lock = threading.Lock()
        self.replay: bytes | None = None


class HostShell:
    """One SSH process for a host. Browser sockets come and go; the process stays."""

    def __init__(self, alias: str, argv: list[str]):
        self.alias = alias
        self.argv = argv
        self.pty: LocalPty | None = None
        self.clients: list[_Client] = []
        self.scroll = bytearray()
        self.lock = threading.Lock()
        self.dead = threading.Event()
        self.killed = False
        self.exit_code: int | None = None

    def start(self):
        self.pty = LocalPty(self.argv, 80, 24)
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        pty = self.pty
        try:
            while pty is not None:
                data = pty.read()
                if not data:
                    break
                self.publish(2, data)
        except Exception:
            pass
        code = None
        try:
            if pty is not None:
                code = pty.poll()
                pty.finish()
        except Exception:
            pass
        self.exit_code = code
        self.dead.set()
        with _sessions_lock:
            if _by_alias.get(self.alias) is self:
                _by_alias.pop(self.alias, None)
        try:
            self.publish(1, json.dumps({"t": "exit", "code": code}).encode())
        except Exception:
            pass

    def publish(self, opcode: int, payload: bytes):
        with self.lock:
            if opcode == 2:
                self.scroll += payload
                extra = len(self.scroll) - SCROLL
                if extra > 0:
                    del self.scroll[:extra]
            clients = list(self.clients)
        for client in clients:
            try:
                _flush(client, opcode, payload)
            except OSError:
                self.detach(client)

    def attach(self, sock: socket.socket) -> _Client:
        client = _Client(sock)
        with self.lock:
            client.replay = bytes(self.scroll)
            dead = self.dead.is_set()
            code = self.exit_code
            self.clients.append(client)
        try:
            _flush(client, None, b"")
            if dead:
                _flush(client, 1, json.dumps({"t": "exit", "code": code}).encode())
        except OSError:
            self.detach(client)
            raise
        return client

    def detach(self, client: _Client):
        with self.lock:
            try:
                self.clients.remove(client)
            except ValueError:
                pass

    def kill(self):
        with self.lock:
            if self.killed:
                return
            self.killed = True
        if self.pty is not None:
            self.pty.close()


def serve(handler, alias: str, argv: list[str]):
    key = (handler.headers.get("Sec-WebSocket-Key") or "").strip()
    if not key:
        handler._send(400, {"error": "websocket required"})
        return
    accept = base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()
    handler.send_response(101, "Switching Protocols")
    handler.send_header("Upgrade", "websocket")
    handler.send_header("Connection", "Upgrade")
    handler.send_header("Sec-WebSocket-Accept", accept)
    handler.end_headers()
    handler.close_connection = True
    try:
        handler.wfile.flush()
    except OSError:
        return
    sock = handler.connection
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(0.5)
    except OSError:
        pass
    try:
        host = session_for(alias, argv)
    except OSError as e:
        try:
            _send(sock, threading.Lock(), 1, json.dumps({"t": "error", "m": f"셸을 시작하지 못했습니다: {e}"}).encode())
            _send(sock, threading.Lock(), 8, b"")
        except OSError:
            pass
        return
    try:
        client = host.attach(sock)
    except OSError:
        return
    try:
        while not host.dead.is_set():
            try:
                opcode, data = _read_message(sock)
            except socket.timeout:
                continue
            except (OSError, EOFError, ValueError):
                break
            if opcode is None:
                break
            if opcode == 8:
                break
            if opcode == 9:
                try:
                    _flush(client, 10, data)
                except OSError:
                    break
                continue
            if opcode == 10:
                continue
            if opcode == 1:
                try:
                    msg = json.loads(data.decode())
                except (UnicodeError, json.JSONDecodeError):
                    continue
                if msg.get("t") == "stop":
                    host.kill()
                    break
                if msg.get("t") == "resize" and host.pty is not None:
                    host.pty.resize(msg.get("cols", 80), msg.get("rows", 24))
            elif opcode == 2 and data and host.pty is not None:
                host.pty.write(data)
    finally:
        host.detach(client)


def _send_raw(sock: socket.socket, opcode: int, payload: bytes):
    n = len(payload)
    if n < 126:
        head = bytes([0x80 | opcode, n])
    elif n < 65536:
        head = bytes([0x80 | opcode, 126]) + n.to_bytes(2, "big")
    else:
        head = bytes([0x80 | opcode, 127]) + n.to_bytes(8, "big")
    sock.sendall(head + payload)


def _send(sock: socket.socket, lock: threading.Lock, opcode: int, payload: bytes):
    with lock:
        _send_raw(sock, opcode, payload)


def _flush(client: _Client, opcode: int | None, payload: bytes):
    """Send any saved output first, then this frame, so a new client is not ahead of the replay."""
    with client.lock:
        if client.replay is not None:
            data = client.replay
            client.replay = None
            if data:
                _send_raw(client.sock, 2, data)
        if opcode is not None:
            _send_raw(client.sock, opcode, payload)


def _read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError
        buf += chunk
    return bytes(buf)


def _read_frame(sock: socket.socket):
    b0, b1 = _read_exact(sock, 2)
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    ln = b1 & 0x7F
    if ln == 126:
        ln = int.from_bytes(_read_exact(sock, 2), "big")
    elif ln == 127:
        ln = int.from_bytes(_read_exact(sock, 8), "big")
    if ln > MAX_FRAME:
        raise ValueError("frame too large")
    mask = _read_exact(sock, 4) if b1 & 0x80 else None
    data = _read_exact(sock, ln) if ln else b""
    if mask:
        data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    return fin, opcode, data


def _read_message(sock: socket.socket):
    opcode = None
    chunks: list[bytes] = []
    while True:
        fin, op, data = _read_frame(sock)
        if op == 0:
            chunks.append(data)
        else:
            opcode = op
            chunks = [data]
        if fin or op in (8, 9, 10):
            return opcode, b"".join(chunks)
