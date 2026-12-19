"""Windows tray icon: menu actions, and surviving the console window closing."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import tray

HERE = Path(__file__).resolve().parent


class IconTest(unittest.TestCase):
    def test_pixels_match_the_logo(self):
        raw = tray.icon_pixels(32)
        self.assertEqual(len(raw), 32 * 32 * 4)
        self.assertEqual(raw[3], 0)  # top-left is outside the rounded square
        white = accent = 0
        for i in range(0, len(raw), 4):
            b, g, r, a = raw[i:i + 4]
            if a < 200:
                continue
            if r > 240 and g > 240 and b > 240:
                white += 1
            if abs(r - 0x5E) < 40 and abs(g - 0x6A) < 40 and abs(b - 0xD2) < 40:
                accent += 1
        self.assertGreater(white, 10)
        self.assertGreater(accent, 100)

    def test_launch_message_says_close_keeps_running(self):
        text = tray.launch_message("http://127.0.0.1:9/", r"C:\Windows\ssh.exe", r"C:\Users\me\.ssh\config")
        self.assertIn("http://127.0.0.1:9/", text)
        self.assertIn("창을 닫아도", text)
        self.assertIn("종료", text)
        self.assertNotIn("Ctrl+C", text)

    def test_status_line_roundtrip(self):
        payload = {"kind": "READY", "url": "http://127.0.0.1:9/", "ssh": "ssh", "config": "c"}
        raw = tray.encode_status(payload)
        self.assertTrue(raw.endswith(b"\n"))
        self.assertEqual(json.loads(raw.decode()), payload)


@unittest.skipUnless(sys.platform == "win32", "windows tray")
class TrayMenuTest(unittest.TestCase):
    def test_click_opens_and_quit_command_quits(self):
        opened, quit_ = [], []
        icon = tray.Tray(
            "http://127.0.0.1:9/",
            on_open=lambda: opened.append("open"),
            on_quit=lambda: quit_.append("quit"),
        )
        icon.start()
        try:
            self.assertTrue(icon._own_icon)
            self.assertEqual(icon.menu_labels(), [tray.MENU_OPEN, tray.MENU_QUIT])
            self.assertEqual([tray.MENU_OPEN, tray.MENU_QUIT], ["열기", "종료"])
            hwnd = int(icon.hwnd)
            self.assertTrue(tray.post_open_click(hwnd))
            self.assertTrue(_wait(lambda: opened == ["open"]))
            # a second click in the same moment is ignored so a double-click opens once
            tray.post_open_click(hwnd)
            time.sleep(0.05)
            self.assertEqual(opened, ["open"])
            self.assertTrue(tray.post_command(hwnd, tray.CMD_QUIT))
            self.assertTrue(_wait(lambda: quit_ == ["quit"]))
            self.assertEqual(tray.find_window(tray.window_title(icon.url)), hwnd)
        finally:
            icon.stop()
            self.assertEqual(tray.find_window(tray.window_title("http://127.0.0.1:9/")), 0)


@unittest.skipUnless(sys.platform == "win32", "windows tray")
class DetachTest(unittest.TestCase):
    def test_closing_the_console_leaves_the_server_running(self):
        port = _free_port()
        self.assertNotEqual(port, 8765)
        data = tempfile.mkdtemp(prefix="pfm-tray-")
        env = os.environ.copy()
        env.pop("PFM_BACKGROUND", None)
        env.pop("PFM_READY_PORT", None)
        before = _windows()
        proc = subprocess.Popen(
            [sys.executable, str(HERE / "pfm.py"),
             "--port", str(port), "--no-browser", "--no-autostart", "--data-dir", data],
            creationflags=0x00000010,  # CREATE_NEW_CONSOLE
            env=env,
            cwd=str(HERE),
        )
        url = f"http://127.0.0.1:{port}/"
        try:
            self.assertTrue(_wait_http(url), "server did not start")
            server_pid = _listening_pid(port)
            self.assertIsNotNone(server_pid)
            self.assertNotEqual(server_pid, proc.pid)
            _close_new_consoles(before)
            try:
                proc.wait(8)
            except subprocess.TimeoutExpired:
                proc.kill()
            self.assertTrue(_wait_http(url), "server died when the console closed")
            self.assertEqual(_listening_pid(port), server_pid)
            hwnd = tray.find_window(f"pfm:{port}")
            self.assertNotEqual(hwnd, 0, "tray window missing")
            self.assertTrue(tray.post_command(hwnd, tray.CMD_QUIT))
            self.assertTrue(_wait(lambda: _listening_pid(port) is None, timeout=8),
                            "종료 did not stop the server")
        finally:
            if proc.poll() is None:
                proc.kill()
            pid = _listening_pid(port)
            if pid:
                subprocess.run(["taskkill", "/PID", str(pid), "/F"],
                               capture_output=True, check=False)


def _wait(pred, timeout=3) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.05)
    return False


def _wait_http(url: str, timeout=20) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            with urllib.request.urlopen(url, timeout=1) as resp:
                if resp.status == 200 and b"Port Forwarding Manager" in resp.read(4000):
                    return True
        except (OSError, urllib.error.URLError):
            time.sleep(0.1)
    return False


def _free_port() -> int:
    for port in range(18765, 18780):
        if port == 8765:
            continue
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    raise unittest.SkipTest("no free test port")


def _listening_pid(port: int):
    out = subprocess.check_output(["netstat", "-ano", "-p", "tcp"], text=True, errors="replace")
    needle = f"127.0.0.1:{port}"
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[1] == needle and parts[3] == "LISTENING":
            return int(parts[-1])
    return None


def _windows():
    import ctypes
    from ctypes import wintypes
    user32 = ctypes.windll.user32
    user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    user32.GetWindowTextLengthW.restype = ctypes.c_int
    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.IsWindowVisible.argtypes = [wintypes.HWND]
    user32.IsWindowVisible.restype = wintypes.BOOL
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    found = []

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def cb(hwnd, _lp):
        if user32.IsWindowVisible(hwnd):
            n = user32.GetWindowTextLengthW(hwnd)
            buf = ctypes.create_unicode_buffer(n + 1)
            user32.GetWindowTextW(hwnd, buf, n + 1)
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            found.append((int(hwnd), int(pid.value), buf.value))
        return True

    proto = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = [proto, wintypes.LPARAM]
    user32.EnumWindows(cb, 0)
    return found


def _process_name(pid: int) -> str:
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    handle = kernel32.OpenProcess(0x1000, False, pid)
    if not handle:
        return ""
    buf = ctypes.create_unicode_buffer(512)
    size = wintypes.DWORD(512)
    kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size))
    kernel32.CloseHandle(handle)
    return buf.value


def _close_new_consoles(before):
    """Close console windows that appeared for this test, and nothing else."""
    import ctypes
    from ctypes import wintypes
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.SendMessageW.restype = ctypes.c_ssize_t
    seen = {hwnd for hwnd, _, _ in before}
    for hwnd, pid, title in _windows():
        title_l = title.lower()
        if hwnd in seen or "python" not in title_l or ".exe" not in title_l:
            continue
        if not _process_name(pid).lower().endswith("windowsterminal.exe"):
            continue
        user32.SendMessageW(wintypes.HWND(hwnd), 0x0010, 0, 0)  # WM_CLOSE


if __name__ == "__main__":
    unittest.main()
