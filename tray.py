"""Windows notification-area icon for pfm.

Closing the console window ends the attached process even when a control
handler returns success, and that would take the tunnels with it. On Windows,
`python pfm.py` therefore starts the real server detached from the console.
This icon opens the UI again and is the way to quit.
"""
from __future__ import annotations

import json
import math
import os
import socket
import subprocess
import sys
import threading
import time

MENU_OPEN = "열기"
MENU_QUIT = "종료"
TIP = "Port Forwarding Manager — 열기 / 종료"

CMD_OPEN = 1
CMD_QUIT = 2
WM_COMMAND = 0x0111
WM_LBUTTONUP = 0x0202
WM_LBUTTONDBLCLK = 0x0203
WM_RBUTTONUP = 0x0205
WM_CONTEXTMENU = 0x007B
WM_NULL = 0x0000
NIN_SELECT = 0x0400
NIN_KEYSELECT = 0x0401
WM_TRAY = 0x8001
WM_APP_STOP = 0x8002

_CLASS = "PfmTray"
_ACCENT = (0x5E, 0x6A, 0xD2, 255)  # same violet as the web UI logo
_dlls = None
_class_ready = False
_pixels: dict[int, bytes] = {}


def window_title(url: str) -> str:
    port = url.rsplit(":", 1)[-1].strip("/")
    return f"pfm:{port}"


def launch_message(url: str, ssh: str, config: str) -> str:
    return (
        f"[pfm] {url}  (ssh: {ssh}, config: {config})\n"
        "[pfm] 창을 닫아도 터널은 계속 실행됩니다. "
        "트레이 아이콘을 누르면 화면이 다시 열리고, 메뉴의 '종료'는 터널과 함께 앱을 끝냅니다."
    )


def encode_status(payload: dict) -> bytes:
    return (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")


def icon_pixels(size: int = 32) -> bytes:
    """BGRA icon: rounded violet square and the UI's forward-arrow mark."""
    cached = _pixels.get(size)
    if cached is not None:
        return cached
    margin = 0.16
    unit = size * (1 - 2 * margin) / 24
    stroke = 2.15 * unit
    radius = size * 0.30
    pad = 0.6

    def xy(vx: float, vy: float) -> tuple[float, float]:
        return (margin * size + vx * unit, margin * size + vy * unit)

    segments = (
        ((5, 12), (15, 12)),
        ((11.5, 7.5), (16, 12)),
        ((16, 12), (11.5, 16.5)),
        ((19, 7), (19, 17)),
    )
    lines = [(xy(*a), xy(*b)) for a, b in segments]
    ss = 4
    acc = [0] * (size * size * 4)
    samples = ss * ss
    for sy in range(size * ss):
        for sx in range(size * ss):
            px = (sx + 0.5) / ss
            py = (sy + 0.5) / ss
            on_mark = False
            for (ax, ay), (bx, by) in lines:
                if _dist_seg(px, py, ax, ay, bx, by) <= stroke / 2:
                    on_mark = True
                    break
            if on_mark:
                color = (255, 255, 255, 255)  # BGRA
            elif _in_round(px, py, pad, pad, size - pad, size - pad, radius):
                r, g, b, a = _ACCENT
                color = (b, g, r, a)
            else:
                color = (0, 0, 0, 0)
            slot = (sy // ss) * size + (sx // ss)
            base = slot * 4
            for i in range(4):
                acc[base + i] += color[i]
    out = bytes(v // samples for v in acc)
    _pixels[size] = out
    return out


def notify_parent(payload: dict):
    """Tell the console process that launched us how startup turned out."""
    port = os.environ.get("PFM_READY_PORT")
    if not port:
        return
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=5) as sock:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.sendall(encode_status(payload))
    except OSError:
        pass


def relaunch(script) -> int | None:
    """Start `script` detached from this console.

    Returns an exit code for this process, or None if startup should continue
    in this (console-attached) process instead.
    """
    if sys.platform != "win32":
        return None
    ready = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ready.bind(("127.0.0.1", 0))
    ready.listen(1)
    env = os.environ.copy()
    env["PFM_BACKGROUND"] = "1"
    env["PFM_READY_PORT"] = str(ready.getsockname()[1])
    try:
        proc = _spawn(script, env)
    except OSError as e:
        ready.close()
        print(f"[pfm] 백그라운드로 넘기지 못했습니다 ({e}). 이 창에서 실행합니다.")
        return None
    try:
        try:
            payload = _accept_status(ready, proc)
        except KeyboardInterrupt:
            if proc.poll() is None:
                proc.kill()
            return 130
    finally:
        ready.close()
    if payload is None:
        if proc.poll() is None:
            proc.kill()
        print("[pfm] 백그라운드 실행이 시작되지 않아 이 창에서 실행합니다.")
        return None
    if payload.get("kind") == "READY":
        print(launch_message(
            str(payload.get("url", "")),
            str(payload.get("ssh", "")),
            str(payload.get("config", "")),
        ), flush=True)
        return 0
    if payload.get("reason") == "tray":
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
        message = payload.get("message") or "트레이를 만들지 못했습니다."
        print(f"[pfm] {message} 이 창에서 실행합니다. 창을 닫으면 터널도 종료됩니다.")
        return None
    message = str(payload.get("message") or "시작하지 못했습니다")
    print(message if message.startswith("[pfm]") else f"[pfm] {message}")
    if proc.poll() is None:
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
    return 1


class Tray:
    """Notification-area icon. Callbacks run on the tray thread."""

    def __init__(self, url: str, on_open, on_quit):
        self.url = url
        self.on_open = on_open
        self.on_quit = on_quit
        self.hwnd = None
        self.thread = None
        self._title = window_title(url)
        self._hicon = None
        self._own_icon = False
        self._removed = False
        self._opened_at = 0.0
        self._ready = threading.Event()
        self._lock = threading.Lock()
        self._error = None
        self._wndproc = None
        self._nid = None

    def start(self):
        _bind()
        self.thread = threading.Thread(target=self._thread_main, name="pfm-tray", daemon=True)
        self.thread.start()
        if not self._ready.wait(5):
            self.stop()
            raise TimeoutError("트레이 창을 만들지 못했습니다")
        if self._error:
            self.stop()
            raise self._error

    def stop(self):
        user32, *_ = _libs()
        hwnd = self.hwnd
        if hwnd:
            user32.PostMessageW(hwnd, WM_APP_STOP, 0, 0)
        if self.thread and self.thread is not threading.current_thread():
            self.thread.join(3)
        self._remove_icon()

    def menu_labels(self) -> list[str]:
        user32, *_ = _libs()
        menu = self._build_menu()
        try:
            labels = []
            count = user32.GetMenuItemCount(menu)
            for i in range(count):
                buf = ctypes_buf()
                user32.GetMenuStringW(menu, i, buf, len(buf), 0x0400)  # MF_BYPOSITION
                if buf.value:
                    labels.append(buf.value)
            return labels
        finally:
            user32.DestroyMenu(menu)

    def _thread_main(self):
        try:
            self._create()
        except Exception as e:
            self._error = e
            self._ready.set()
            return
        self._ready.set()
        self._loop()

    def _create(self):
        user32, shell32, kernel32, gdi32 = _libs()
        _ensure_class()
        hinst = kernel32.GetModuleHandleW(None)
        hwnd = user32.CreateWindowExW(
            0x80, _CLASS, self._title, 0,  # WS_EX_TOOLWINDOW, hidden
            0, 0, 0, 0, None, None, hinst, None)
        if not hwnd:
            raise OSError(ctypes_last(), "트레이 창을 만들지 못했습니다")
        self.hwnd = hwnd
        _HWNDS[int(hwnd)] = self
        try:
            self._hicon, self._own_icon = _make_icon(user32, gdi32)
            self._add_icon(shell32)
        except Exception:
            _HWNDS.pop(int(hwnd), None)
            user32.DestroyWindow(hwnd)
            self.hwnd = None
            raise

    def _add_icon(self, shell32):
        nid = _NID()
        import ctypes
        nid.cbSize = ctypes.sizeof(nid)
        nid.hWnd = self.hwnd
        nid.uID = 1
        nid.uFlags = 0x1 | 0x2 | 0x4 | 0x80  # message, icon, tip, showtip
        nid.uCallbackMessage = WM_TRAY
        nid.hIcon = self._hicon
        nid.szTip = TIP
        self._nid = nid
        if not shell32.Shell_NotifyIconW(0, ctypes_byref(nid)):  # NIM_ADD
            raise OSError(ctypes_last(), "트레이 아이콘을 추가하지 못했습니다")

    def _loop(self):
        user32, *_ = _libs()
        msg = _MSG()
        while True:
            rc = user32.GetMessageW(ctypes_byref(msg), None, 0, 0)
            if rc == 0 or rc == -1:
                return
            user32.TranslateMessage(ctypes_byref(msg))
            user32.DispatchMessageW(ctypes_byref(msg))

    def _popup(self):
        user32, *_ = _libs()
        menu = self._build_menu()
        pt = _POINT()
        user32.GetCursorPos(ctypes_byref(pt))
        user32.SetForegroundWindow(self.hwnd)
        cmd = user32.TrackPopupMenu(
            menu, 0x0008 | 0x0020 | 0x0002 | 0x0080 | 0x0100,  # right/bottom, return command
            int(pt.x), int(pt.y), 0, self.hwnd, None)
        user32.PostMessageW(self.hwnd, WM_NULL, 0, 0)
        user32.DestroyMenu(menu)
        if cmd:
            self._command(int(cmd))

    def _build_menu(self):
        user32, *_ = _libs()
        menu = user32.CreatePopupMenu()
        user32.AppendMenuW(menu, 0, CMD_OPEN, MENU_OPEN)
        user32.AppendMenuW(menu, 0x0800, 0, None)  # separator
        user32.AppendMenuW(menu, 0, CMD_QUIT, MENU_QUIT)
        return menu

    def _tray_event(self, lparam):
        event = int(lparam) & 0xFFFFFFFF
        if event in (WM_LBUTTONUP, WM_LBUTTONDBLCLK, NIN_SELECT, NIN_KEYSELECT):
            self._open()
        elif event in (WM_RBUTTONUP, WM_CONTEXTMENU):
            self._popup()

    def _open(self):
        now = time.monotonic()
        if now - self._opened_at < 0.4:
            return
        self._opened_at = now
        self.on_open()

    def _command(self, cmd: int):
        try:
            if cmd == CMD_OPEN:
                self._open()
            elif cmd == CMD_QUIT:
                self.on_quit()
        except Exception:
            pass

    def _on_stop(self):
        user32, *_ = _libs()
        self._remove_icon()
        hwnd, self.hwnd = self.hwnd, None
        if hwnd:
            _HWNDS.pop(int(hwnd), None)
            user32.DestroyWindow(hwnd)
        user32.PostQuitMessage(0)

    def _remove_icon(self):
        with self._lock:
            if self._removed:
                return
            self._removed = True
            nid = self._nid
            hicon, own = self._hicon, self._own_icon
            self._hicon = None
        if nid is not None:
            try:
                _libs()[1].Shell_NotifyIconW(2, ctypes_byref(nid))  # NIM_DELETE
            except OSError:
                pass
        if own and hicon:
            try:
                _libs()[0].DestroyIcon(hicon)
            except OSError:
                pass


def _accept_status(ready: socket.socket, proc: subprocess.Popen):
    ready.settimeout(0.2)
    deadline = time.time() + 20
    while time.time() < deadline:
        if proc.poll() is not None:
            return None
        try:
            conn, _ = ready.accept()
        except TimeoutError:
            continue
        with conn:
            conn.settimeout(5)
            data = b""
            while b"\n" not in data and len(data) < 8000:
                chunk = conn.recv(1024)
                if not chunk:
                    break
                data += chunk
        try:
            return json.loads(data.decode("utf-8").strip())
        except json.JSONDecodeError:
            return {"kind": "FAIL", "reason": "bad", "message": "백그라운드 실행 응답을 읽지 못했습니다."}
    return None


def _spawn(script, env: dict) -> subprocess.Popen:
    base = 0x00000008 | 0x00000200 | 0x08000000  # DETACHED | NEW_PROCESS_GROUP | NO_WINDOW
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 0
    last = None
    for flags in (base | 0x01000000, base):  # BREAKAWAY_FROM_JOB, then without
        try:
            return subprocess.Popen(
                [sys.executable, str(script), *sys.argv[1:]],
                env=env,
                cwd=os.getcwd(),
                creationflags=flags,
                startupinfo=si,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
            )
        except OSError as e:
            last = e
    raise last


def _dist_seg(px, py, ax, ay, bx, by) -> float:
    dx, dy = bx - ax, by - ay
    length = dx * dx + dy * dy
    if length == 0:
        return math.hypot(px - ax, py - ay)
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / length))
    return math.hypot(px - (ax + t * dx), py - (ay + t * dy))


def _in_round(px, py, left, top, right, bottom, radius) -> bool:
    ix = min(max(px, left + radius), right - radius)
    iy = min(max(py, top + radius), bottom - radius)
    return math.hypot(px - ix, py - iy) <= radius


def _bind():
    global _dlls
    if _dlls:
        return _dlls
    if sys.platform != "win32":
        raise OSError("tray is Windows-only")
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
    LRESULT = ctypes.c_ssize_t

    user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.DefWindowProcW.restype = LRESULT
    user32.RegisterClassW.argtypes = [ctypes.c_void_p]
    user32.RegisterClassW.restype = wintypes.ATOM
    user32.CreateWindowExW.argtypes = [
        wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID]
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.DestroyWindow.argtypes = [wintypes.HWND]
    user32.DestroyWindow.restype = wintypes.BOOL
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.PostMessageW.restype = wintypes.BOOL
    user32.PostQuitMessage.argtypes = [ctypes.c_int]
    user32.GetMessageW.argtypes = [ctypes.c_void_p, wintypes.HWND, wintypes.UINT, wintypes.UINT]
    user32.GetMessageW.restype = ctypes.c_int
    user32.TranslateMessage.argtypes = [ctypes.c_void_p]
    user32.TranslateMessage.restype = wintypes.BOOL
    user32.DispatchMessageW.argtypes = [ctypes.c_void_p]
    user32.DispatchMessageW.restype = LRESULT
    user32.CreatePopupMenu.restype = wintypes.HMENU
    user32.DestroyMenu.argtypes = [wintypes.HMENU]
    user32.DestroyMenu.restype = wintypes.BOOL
    user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
    user32.AppendMenuW.restype = wintypes.BOOL
    user32.TrackPopupMenu.argtypes = [
        wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.HWND, ctypes.c_void_p]
    user32.TrackPopupMenu.restype = ctypes.c_int
    user32.GetCursorPos.argtypes = [ctypes.c_void_p]
    user32.GetCursorPos.restype = wintypes.BOOL
    user32.SetForegroundWindow.argtypes = [wintypes.HWND]
    user32.SetForegroundWindow.restype = wintypes.BOOL
    user32.GetMenuItemCount.argtypes = [wintypes.HMENU]
    user32.GetMenuItemCount.restype = ctypes.c_int
    user32.GetMenuStringW.argtypes = [wintypes.HMENU, wintypes.UINT, wintypes.LPWSTR, ctypes.c_int, wintypes.UINT]
    user32.GetMenuStringW.restype = ctypes.c_int
    user32.LoadIconW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR]
    user32.LoadIconW.restype = wintypes.HICON
    user32.CreateIconIndirect.argtypes = [ctypes.c_void_p]
    user32.CreateIconIndirect.restype = wintypes.HICON
    user32.DestroyIcon.argtypes = [wintypes.HICON]
    user32.DestroyIcon.restype = wintypes.BOOL
    user32.GetDC.argtypes = [wintypes.HWND]
    user32.GetDC.restype = wintypes.HDC
    user32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
    user32.ReleaseDC.restype = ctypes.c_int
    user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
    user32.FindWindowW.restype = wintypes.HWND
    kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetModuleHandleW.restype = wintypes.HINSTANCE
    gdi32.CreateDIBSection.argtypes = [
        wintypes.HDC, ctypes.c_void_p, wintypes.UINT, ctypes.POINTER(ctypes.c_void_p),
        wintypes.HANDLE, wintypes.DWORD]
    gdi32.CreateDIBSection.restype = wintypes.HBITMAP
    gdi32.CreateBitmap.argtypes = [ctypes.c_int, ctypes.c_int, wintypes.UINT, wintypes.UINT, ctypes.c_void_p]
    gdi32.CreateBitmap.restype = wintypes.HBITMAP
    gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
    gdi32.DeleteObject.restype = wintypes.BOOL
    shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.c_void_p]
    shell32.Shell_NotifyIconW.restype = wintypes.BOOL
    _dlls = (user32, shell32, kernel32, gdi32)
    return _dlls


def _ensure_class():
    global _class_ready
    if _class_ready:
        return
    import ctypes
    from ctypes import wintypes

    user32, _, kernel32, _ = _libs()
    LRESULT = ctypes.c_ssize_t

    @ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
    def wndproc(hwnd, msg, wparam, lparam):
        tray = _HWNDS.get(int(hwnd))
        if tray is not None:
            try:
                if msg == WM_TRAY:
                    tray._tray_event(lparam)
                    return 0
                if msg == WM_COMMAND:
                    tray._command(int(wparam) & 0xFFFF)
                    return 0
                if msg == WM_APP_STOP:
                    tray._on_stop()
                    return 0
            except Exception:
                return 0
        return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    cls = _WNDCLASS()
    cls.lpfnWndProc = wndproc
    cls.hInstance = kernel32.GetModuleHandleW(None)
    cls.lpszClassName = _CLASS
    atom = user32.RegisterClassW(ctypes.byref(cls))
    if not atom and ctypes.get_last_error() not in (0, 1410):
        raise OSError(ctypes.get_last_error(), "트레이 창 클래스를 등록하지 못했습니다")
    # Keep the callback and the class struct alive for the process lifetime.
    _ensure_class.wndproc = wndproc
    _ensure_class.cls = cls
    _class_ready = True


_HWNDS: dict[int, Tray] = {}


def _make_icon(user32, gdi32):
    import ctypes
    from ctypes import wintypes

    size = 32
    raw = icon_pixels(size)
    premul = bytearray(len(raw))
    for i in range(0, len(raw), 4):
        b, g, r, a = raw[i:i + 4]
        premul[i] = b * a // 255
        premul[i + 1] = g * a // 255
        premul[i + 2] = r * a // 255
        premul[i + 3] = a
    bmi = _BMI()
    bmi.biSize = ctypes.sizeof(bmi)
    bmi.biWidth = size
    bmi.biHeight = -size  # top-down
    bmi.biPlanes = 1
    bmi.biBitCount = 32
    bits = ctypes.c_void_p()
    hdc = user32.GetDC(None)
    color = None
    mask = None
    try:
        color = gdi32.CreateDIBSection(hdc, ctypes.byref(bmi), 0, ctypes.byref(bits), None, 0)
        if not color or not bits:
            return _fallback_icon(user32), False
        ctypes.memmove(bits, bytes(premul), len(premul))
        mask = gdi32.CreateBitmap(size, size, 1, 1, None)
        info = _ICONINFO()
        info.fIcon = True
        info.hbmMask = mask
        info.hbmColor = color
        hicon = user32.CreateIconIndirect(ctypes.byref(info))
    finally:
        if color:
            gdi32.DeleteObject(color)
        if mask:
            gdi32.DeleteObject(mask)
        if hdc:
            user32.ReleaseDC(None, hdc)
    if not hicon:
        return _fallback_icon(user32), False
    return hicon, True


def _fallback_icon(user32):
    import ctypes
    return user32.LoadIconW(None, ctypes.cast(ctypes.c_void_p(32512), ctypes.c_wchar_p))


def _libs():
    if not _dlls:
        _bind()
    return _dlls


def find_window(title: str) -> int:
    user32, *_ = _libs()
    hwnd = user32.FindWindowW(_CLASS, title)
    return int(hwnd or 0)


def post_command(hwnd: int, cmd: int) -> bool:
    from ctypes import wintypes
    user32, *_ = _libs()
    return bool(user32.PostMessageW(wintypes.HWND(hwnd), WM_COMMAND, cmd, 0))


def post_open_click(hwnd: int) -> bool:
    from ctypes import wintypes
    user32, *_ = _libs()
    return bool(user32.PostMessageW(wintypes.HWND(hwnd), WM_TRAY, 1, WM_LBUTTONUP))


def ctypes_last() -> int:
    import ctypes
    return ctypes.get_last_error()


def ctypes_byref(obj):
    import ctypes
    return ctypes.byref(obj)


def ctypes_buf():
    import ctypes
    return ctypes.create_unicode_buffer(64)


def _WNDCLASS():
    import ctypes
    from ctypes import wintypes
    LRESULT = ctypes.c_ssize_t
    proc_t = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

    class WNDCLASSW(ctypes.Structure):
        _fields_ = [
            ("style", wintypes.UINT),
            ("lpfnWndProc", proc_t),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", wintypes.HINSTANCE),
            ("hIcon", wintypes.HICON),
            ("hCursor", wintypes.HANDLE),
            ("hbrBackground", wintypes.HBRUSH),
            ("lpszMenuName", wintypes.LPCWSTR),
            ("lpszClassName", wintypes.LPCWSTR),
        ]
    _WNDCLASS.proc_t = proc_t
    return WNDCLASSW()


def _NID():
    import ctypes
    from ctypes import wintypes

    class NOTIFYICONDATAW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("hWnd", wintypes.HWND),
            ("uID", wintypes.UINT),
            ("uFlags", wintypes.UINT),
            ("uCallbackMessage", wintypes.UINT),
            ("hIcon", wintypes.HICON),
            ("szTip", wintypes.WCHAR * 128),
        ]
    _NID.cls = NOTIFYICONDATAW
    return NOTIFYICONDATAW()


def _MSG():
    import ctypes
    from ctypes import wintypes

    class MSG(ctypes.Structure):
        _fields_ = [
            ("hwnd", wintypes.HWND),
            ("message", wintypes.UINT),
            ("wParam", wintypes.WPARAM),
            ("lParam", wintypes.LPARAM),
            ("time", wintypes.DWORD),
            ("pt", wintypes.POINT),
        ]
    return MSG()


def _POINT():
    from ctypes import wintypes
    return wintypes.POINT()


def _BMI():
    import ctypes
    from ctypes import wintypes

    class BITMAPINFOHEADER(ctypes.Structure):
        _fields_ = [
            ("biSize", wintypes.DWORD),
            ("biWidth", wintypes.LONG),
            ("biHeight", wintypes.LONG),
            ("biPlanes", wintypes.WORD),
            ("biBitCount", wintypes.WORD),
            ("biCompression", wintypes.DWORD),
            ("biSizeImage", wintypes.DWORD),
            ("biXPelsPerMeter", wintypes.LONG),
            ("biYPelsPerMeter", wintypes.LONG),
            ("biClrUsed", wintypes.DWORD),
            ("biClrImportant", wintypes.DWORD),
        ]
    return BITMAPINFOHEADER()


def _ICONINFO():
    import ctypes
    from ctypes import wintypes

    class ICONINFO(ctypes.Structure):
        _fields_ = [
            ("fIcon", wintypes.BOOL),
            ("xHotspot", wintypes.DWORD),
            ("yHotspot", wintypes.DWORD),
            ("hbmMask", wintypes.HBITMAP),
            ("hbmColor", wintypes.HBITMAP),
        ]
    return ICONINFO()
