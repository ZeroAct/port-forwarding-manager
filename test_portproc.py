import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from argparse import Namespace
from pathlib import Path
from unittest import mock

import portproc

# --------------------------------------------------------------------------
# fixtures (captured shapes of real output)
# --------------------------------------------------------------------------

PROC_TCP = """\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1111 1 0000000000000000 100 0 0 10 0
   1: 00000000:1F91 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2222 1 0000000000000000 100 0 0 10 0
   2: 0501A8C0:1F92 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 5555 1 0000000000000000 100 0 0 10 0
   3: 3500007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   101        0 6666 1 0000000000000000 100 0 0 10 0
   4: 0100007F:1F90 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 7777 1 0000000000000000 20 4 30 10 -1
"""
PROC_TCP6 = """\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 3333 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000000000000:2328 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 4444 1 0000000000000000 100 0 0 10 0
   2: 0000000000000000FFFF00000100007F:2329 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 8888 1 0000000000000000 100 0 0 10 0
"""

SS = """\
LISTEN 0      128          127.0.0.1:8080       0.0.0.0:*    users:(("python3",pid=1234,fd=3),("python3",pid=1300,fd=3))
LISTEN 0      4096             [::1]:8080          [::]:*    users:(("python3",pid=1234,fd=4))
LISTEN 0      511            0.0.0.0:80         0.0.0.0:*
LISTEN 0      4096     127.0.0.53%lo:53         0.0.0.0:*    users:(("systemd-resolve",pid=600,fd=14))
LISTEN 0      128        192.168.1.5:8082       0.0.0.0:*    users:(("nginx",pid=700,fd=6))
"""

LSOF = """\
p501
cControlCenter
f9
n*:7000
f10
n*:7000
p1234
cPython
f3
n127.0.0.1:8080
f4
n[::1]:8080
p2222
ccom.docker.backend
f50
n192.168.65.1:8082
f51
n*:5432
p3333
cssh
f5
n127.0.0.1:52000->127.0.0.1:22
"""
PS = """\
  501 /System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter
 1234 /usr/local/bin/python3 -m http.server 8080
"""

NETSTAT_EN = """
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1052
  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4
  TCP    127.0.0.1:8080         0.0.0.0:0              LISTENING       4321
  TCP    127.0.0.1:8080         127.0.0.1:50123        ESTABLISHED     4321
  TCP    127.0.0.1:50123        127.0.0.1:8080         ESTABLISHED     9876
  TCP    192.168.0.10:139       0.0.0.0:0              LISTENING       4
  TCP    [::]:135               [::]:0                 LISTENING       1052
  TCP    [::1]:8080             [::]:0                 LISTENING       4321
  TCP    [fe80::1%12]:9000      [::]:0                 LISTENING       77
  UDP    0.0.0.0:500            *:*                                    3404
"""
NETSTAT_KO = """
활성 연결

  프로토콜  로컬 주소              외부 주소              상태            PID
  TCP    127.0.0.1:9090         0.0.0.0:0              수신 대기       2468
  TCP    127.0.0.1:9090         127.0.0.1:60000        연결됨          2468
  TCP    [::1]:9091             [::]:0                 수신 대기       1357
  TCP    0.0.0.0:9092           0.0.0.0:0              ABHÖREN         99
"""
TASKLIST = """\
"System Idle Process","0","Services","0","8 K"
"System","4","Services","0","1,234 K"
"svchost.exe","1052","Services","0","12,000 K"
"python.exe","4321","Console","1","20,480 K"
"""


def done(stdout="", returncode=0, stderr=""):
    enc = lambda s: s.encode("utf-8") if isinstance(s, str) else s
    return subprocess.CompletedProcess([], returncode, enc(stdout), enc(stderr))


def owner(port, pid, name="python3"):
    return {"port": port, "pid": pid, "name": name, "cmd": None, "addr": "127.0.0.1", "user": None}


class Helpers(unittest.TestCase):
    def test_blocks_localhost(self):
        for a in ("127.0.0.1", "0.0.0.0", "::", "[::]", "::1", "[::1]", "*", "::ffff:127.0.0.1", "[::%3]"):
            self.assertTrue(portproc.blocks_localhost(a), a)
        for a in ("192.168.1.5", "127.0.0.53", "fe80::1%12", "10.0.0.1", "nonsense"):
            self.assertFalse(portproc.blocks_localhost(a), a)

    def test_parse_ports(self):
        self.assertEqual(portproc.parse_ports("8080, 9000-9002,"), {8080, 9000, 9001, 9002})
        self.assertEqual(portproc.parse_ports(""), set())
        self.assertEqual(len(portproc.parse_ports("1-2000")), 2000)  # merged rules may exceed 1000
        self.assertEqual(len(portproc.parse_ports("20000-20999")), 1000)
        self.assertEqual(len(portproc.parse_ports(f"1-{portproc.MAX_QUERY_PORTS}")), portproc.MAX_QUERY_PORTS)
        for bad in ("abc", "0", "70000", "9-8", "1-65536", "8080;rm"):
            with self.assertRaises(ValueError, msg=bad):
                portproc.parse_ports(bad)
        # the whole range (or many smaller ranges adding up) is refused, not probed
        for big in ("1-65535", f"1-{portproc.MAX_QUERY_PORTS + 1}", "1-3000,10000-12000"):
            with self.assertRaisesRegex(ValueError, "너무 많습니다", msg=big):
                portproc.parse_ports(big)

    def test_port_in_use_checks_v4_and_v6_loopback(self):
        def probe(results):
            calls = []

            def fails(family, host, port):
                calls.append(host)
                return results[host]
            with mock.patch.object(portproc, "_bind_fails", side_effect=fails), \
                    mock.patch.object(portproc.socket, "has_ipv6", True):
                return portproc.port_in_use(8080), calls
        self.assertEqual(probe({"127.0.0.1": False, "::1": False}), (False, ["127.0.0.1", "::1"]))
        self.assertEqual(probe({"127.0.0.1": False, "::1": True}), (True, ["127.0.0.1", "::1"]))
        self.assertEqual(probe({"127.0.0.1": True, "::1": False}), (True, ["127.0.0.1"]))
        self.assertEqual(probe({"127.0.0.1": False, "::1": None}), (False, ["127.0.0.1", "::1"]))  # no IPv6

    def fake_socket(self, bind_error=None, create_error=None):
        sock = mock.Mock()
        if bind_error:
            sock.bind.side_effect = bind_error
        factory = mock.Mock(side_effect=create_error, return_value=sock)
        return factory, sock

    def test_bind_probe_socket_options(self):
        for plat, reuse in [("linux", True), ("win32", False), ("darwin", False)]:
            factory, sock = self.fake_socket()
            with mock.patch.object(portproc.socket, "socket", factory), \
                    mock.patch.object(portproc, "platform_key", return_value=plat):
                self.assertFalse(portproc._bind_fails(socket.AF_INET6, "::1", 8080))
            opts = [c[0][:2] for c in sock.setsockopt.call_args_list]
            self.assertIn((socket.IPPROTO_IPV6, socket.IPV6_V6ONLY), opts, plat)
            self.assertEqual((socket.SOL_SOCKET, socket.SO_REUSEADDR) in opts, reuse, plat)
            sock.bind.assert_called_once_with(("::1", 8080))
            sock.close.assert_called_once()

    def test_bind_probe_ipv6_unavailable_is_ignored(self):
        import errno
        cases = [(None, OSError(errno.EAFNOSUPPORT, "no v6")),
                 (OSError(errno.EADDRNOTAVAIL, "no ::1"), None),
                 (OSError(errno.EAFNOSUPPORT, "no v6"), None)]
        for bind_error, create_error in cases:
            factory, _ = self.fake_socket(bind_error, create_error)
            with mock.patch.object(portproc.socket, "socket", factory):
                self.assertIsNone(portproc._bind_fails(socket.AF_INET6, "::1", 8080))
        # a busy v6 port, and any v4 failure, still count as in use
        for family, host in [(socket.AF_INET6, "::1"), (socket.AF_INET, "127.0.0.1")]:
            factory, _ = self.fake_socket(OSError(errno.EADDRINUSE, "busy"))
            with mock.patch.object(portproc.socket, "socket", factory):
                self.assertTrue(portproc._bind_fails(family, host, 8080))

    def test_describe_groups_ports(self):
        owners = [owner(9000, 7), owner(9001, 7), owner(9002, 7), owner(8080, None, None),
                  owner(8081, 12, None)]
        self.assertEqual(portproc.describe(owners),
                         "8080 (PID 확인 불가), 8081 (PID 12), 9000-9002 (python3, PID 7)")


class Linux(unittest.TestCase):
    def test_parse_proc_net_tcp(self):
        rows = portproc.parse_proc_net_tcp(PROC_TCP, None, "little")
        self.assertEqual(rows, [(8080, "127.0.0.1", 1000, 1111), (8081, "0.0.0.0", 0, 2222)])
        rows6 = portproc.parse_proc_net_tcp(PROC_TCP6, None, "little")
        self.assertEqual(rows6, [(8080, "::1", 1000, 3333), (9000, "::", 1000, 4444),
                                 (9001, "127.0.0.1", 1000, 8888)])
        self.assertEqual(portproc.parse_proc_net_tcp(PROC_TCP, {8081}, "little"), [(8081, "0.0.0.0", 0, 2222)])

    def test_big_endian_word_order(self):
        self.assertEqual(portproc._hex_addr("7F000001", "big"), "127.0.0.1")

    def test_proc_tree(self):
        with tempfile.TemporaryDirectory() as root:
            r = Path(root)
            (r / "net").mkdir()
            (r / "net" / "tcp").write_text(PROC_TCP)
            (r / "net" / "tcp6").write_text(PROC_TCP6)

            def proc(pid, comm, cmdline, links):
                d = r / str(pid)
                (d / "fd").mkdir(parents=True)
                (d / "comm").write_text(comm + "\n")
                (d / "cmdline").write_bytes(cmdline)
                for fd, target in links.items():
                    os.symlink(target, d / "fd" / str(fd))

            proc(1234, "python3", b"python3\0-m\0http.server\08080\0",
                 {3: "socket:[1111]", 4: "socket:[3333]", 5: "/dev/null", 6: "socket:[1111]"})
            proc(1300, "python3", b"python3\0worker\0", {3: "socket:[1111]"})
            proc(5555, "node", b"node\0server.js\0", {7: "socket:[4444]"})
            (r / "self").mkdir()

            out = portproc._merge(portproc.find_linux({8080, 8081, 9000, 9001}, root=str(r)))
        self.assertEqual(sorted(out), [8080, 8081, 9000, 9001])
        p8080 = out[8080]
        self.assertEqual([e["pid"] for e in p8080], [1234, 1300])
        self.assertEqual(p8080[0]["addr"], "127.0.0.1, ::1")  # v4 + v6 of the same process merged
        self.assertEqual(p8080[0]["cmd"], "python3 -m http.server 8080")
        self.assertEqual(out[9000][0]["name"], "node")
        # held by another user's process: no pid, but say whose
        self.assertIsNone(out[8081][0]["pid"])
        self.assertEqual(out[8081][0]["user"], "root")
        self.assertIsNone(out[9001][0]["pid"])

    def test_parse_ss(self):
        out = portproc.parse_ss(SS, None)
        self.assertEqual([(e["port"], e["pid"], e["name"], e["addr"]) for e in out], [
            (8080, 1234, "python3", "127.0.0.1"), (8080, 1300, "python3", "127.0.0.1"),
            (8080, 1234, "python3", "::1"), (80, None, None, "0.0.0.0")])

    def test_falls_back_to_ss_without_proc(self):
        with tempfile.TemporaryDirectory() as root, \
                mock.patch.object(portproc, "_run", return_value=done(SS)) as run:
            out = portproc.find_linux({8080}, root=root)
        self.assertIn("-Hltnp", run.call_args[0][0])
        self.assertEqual({e["pid"] for e in out}, {1234, 1300})


class MacOS(unittest.TestCase):
    def test_parse_lsof(self):
        out = portproc.parse_lsof(LSOF, None)
        self.assertEqual([(e["port"], e["pid"], e["name"], e["addr"]) for e in out], [
            (7000, 501, "ControlCenter", "*"), (7000, 501, "ControlCenter", "*"),
            (8080, 1234, "Python", "127.0.0.1"), (8080, 1234, "Python", "::1"),
            (5432, 2222, "com.docker.backend", "*")])

    def test_backend_one_lsof_call_for_all_ports(self):
        def run(cmd, timeout=None):
            return done(LSOF if "lsof" in cmd[0] else PS)
        with mock.patch.object(portproc, "_run", side_effect=run) as r, \
                mock.patch.object(portproc, "platform_key", return_value="darwin"):
            out = portproc.find(range(7000, 9000), fresh=True)
        lsof_calls = [c for c in r.call_args_list if "lsof" in c[0][0][0]]
        self.assertEqual(len(lsof_calls), 1)
        self.assertIn("-sTCP:LISTEN", lsof_calls[0][0][0])
        self.assertEqual(sorted(out), [7000, 8080])
        self.assertEqual(len(out[7000]), 1)  # two fds of one process -> one owner
        self.assertEqual(out[8080][0]["cmd"], "/usr/local/bin/python3 -m http.server 8080")

    def test_lsof_nothing_found_is_empty(self):
        with mock.patch.object(portproc, "_run", return_value=done("", 1)):
            self.assertEqual(portproc.find_lsof({8080}), [])

    def test_lsof_missing_is_reported(self):
        with mock.patch.object(portproc.subprocess, "run", side_effect=FileNotFoundError), \
                mock.patch.object(portproc, "platform_key", return_value="darwin"):
            occ, note = portproc.occupancy([], fresh=True)
            self.assertEqual((occ, note), ({}, None))  # nothing asked, nothing run
            with mock.patch.object(portproc, "port_in_use", return_value=False):
                occ, note = portproc.occupancy([65000], fresh=True)
        self.assertEqual(occ, {})
        self.assertIn("lsof", note)


class Windows(unittest.TestCase):
    def test_parse_netstat_english(self):
        out = portproc.parse_netstat(NETSTAT_EN, None)
        self.assertEqual([(e["port"], e["pid"], e["addr"]) for e in out], [
            (135, 1052, "0.0.0.0"), (445, 4, "0.0.0.0"), (8080, 4321, "127.0.0.1"),
            (135, 1052, "::"), (8080, 4321, "::1")])

    def test_parse_netstat_localized(self):
        expect = [(9090, 2468), (9091, 1357), (9092, 99)]
        out = portproc.parse_netstat(NETSTAT_KO, None)
        self.assertEqual([(e["port"], e["pid"]) for e in out], expect)
        # raw cp949 bytes (Korean Windows) still parse even if they cannot be decoded here
        out = portproc.parse_netstat(portproc.decode(NETSTAT_KO.encode("cp949", "replace")), None)
        self.assertEqual([(e["port"], e["pid"]) for e in out], expect)

    def test_parse_tasklist(self):
        self.assertEqual(portproc.parse_tasklist(TASKLIST),
                         {0: "System Idle Process", 4: "System", 1052: "svchost.exe", 4321: "python.exe"})

    def run_windows(self, image_paths):
        def run(cmd, timeout=None):
            return done(NETSTAT_EN if "netstat" in cmd[0].lower() else TASKLIST)
        with mock.patch.object(portproc, "_run", side_effect=run) as r, \
                mock.patch.object(portproc, "win_image_paths", side_effect=image_paths), \
                mock.patch.object(portproc, "platform_key", return_value="win32"):
            out = portproc.find([135, 445, 8080, 9000], fresh=True)
        return out, [c[0][0] for c in r.call_args_list]

    def test_backend_names_from_tasklist(self):
        out, cmds = self.run_windows(OSError("no ctypes"))
        self.assertIn("-ano", cmds[0])
        self.assertEqual(out[8080][0]["name"], "python.exe")
        self.assertEqual(out[8080][0]["addr"], "127.0.0.1, ::1")
        self.assertEqual(out[445][0]["name"], "System")
        self.assertNotIn(9000, out)  # link-local listener does not block localhost

    def test_backend_names_from_openprocess(self):
        paths = {1052: r"C:\Windows\System32\svchost.exe", 4321: r"C:\Python312\python.exe", 4: ""}
        out, cmds = self.run_windows(lambda pids: {p: v for p, v in paths.items() if v and p in pids})
        self.assertEqual(out[8080][0]["name"], "python.exe")
        self.assertEqual(out[8080][0]["cmd"], r"C:\Python312\python.exe")
        self.assertEqual(len(cmds), 2)  # pid 4 had no path, so tasklist filled it in
        self.assertEqual(out[445][0]["name"], "System")


class IPv6Rows(unittest.TestCase):
    """::1 / [::1] / [::] listeners are kept by every parser; connections are not listeners."""

    def test_proc_net_tcp6(self):
        text = PROC_TCP6.splitlines()[0] + """
   0: 00000000000000000000000001000000:1771 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 9001 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000000000000:1772 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 9002 1 0000000000000000 100 0 0 10 0
   2: 00000000000000000000000001000000:1773 00000000000000000000000001000000:C350 01 00000000:00000000 00:00000000 00000000  1000        0 9003 1 0000000000000000 20 4 30 10 -1
"""
        rows = portproc.parse_proc_net_tcp(text, None, "little")
        self.assertEqual([(p, a) for p, a, _, _ in rows], [(6001, "::1"), (6002, "::")])

    def test_ss(self):
        text = ("LISTEN 0 128 [::1]:6001 [::]:* users:((\"node\",pid=11,fd=3))\n"
                "LISTEN 0 128 [::]:6002 [::]:* users:((\"node\",pid=12,fd=3))\n"
                "ESTAB  0 0   [::1]:6003 [::1]:50000 users:((\"node\",pid=13,fd=3))\n")
        out = portproc.parse_ss(text, None)
        self.assertEqual([(e["port"], e["pid"], e["addr"]) for e in out], [(6001, 11, "::1"), (6002, 12, "::")])

    def test_lsof(self):
        text = "p11\ncnode\nf3\nn[::1]:6001\np12\ncnode\nf3\nn[::]:6002\np13\ncnode\nf3\nn[::1]:6003->[::1]:50000\n"
        out = portproc.parse_lsof(text, None)
        self.assertEqual([(e["port"], e["pid"], e["addr"]) for e in out], [(6001, 11, "::1"), (6002, 12, "::")])

    def test_netstat(self):
        text = ("  TCP    [::1]:6001             [::]:0                 LISTENING       11\n"
                "  TCP    [::]:6002              [::]:0                 LISTENING       12\n"
                "  TCP    [::1]:6003             [::1]:50000            ESTABLISHED     13\n"
                "  TCP    [::1]:50000            [::1]:6003             ESTABLISHED     14\n"
                "  TCP    127.0.0.1:6004         127.0.0.1:6005         TIME_WAIT       0\n")
        out = portproc.parse_netstat(text, None)
        self.assertEqual([(e["port"], e["pid"], e["addr"]) for e in out], [(6001, 11, "::1"), (6002, 12, "::")])


class Lookup(unittest.TestCase):
    def test_empty_request_runs_nothing(self):
        with mock.patch.dict(portproc.BACKENDS, {portproc.platform_key(): mock.Mock()}) as b:
            self.assertEqual(portproc.find([]), {})
            b[portproc.platform_key()].assert_not_called()

    def test_free_ports_are_empty_not_errors(self):
        with mock.patch.dict(portproc.BACKENDS, {portproc.platform_key(): lambda want: []}), \
                mock.patch.object(portproc, "port_in_use", return_value=False):
            self.assertEqual(portproc.occupancy([8080, 8081], fresh=True), ({}, None))

    def test_cache_and_fresh(self):
        backend = mock.Mock(return_value=[owner(8080, 1)])
        with mock.patch.dict(portproc.BACKENDS, {portproc.platform_key(): backend}):
            portproc.find([8080], fresh=True)
            portproc.find([8080])
            self.assertEqual(backend.call_count, 1)
            portproc.find([8080], fresh=True)
            self.assertEqual(backend.call_count, 2)

    def test_probe_fills_unknown_owner_but_skips_live_tunnel_ports(self):
        with mock.patch.dict(portproc.BACKENDS, {portproc.platform_key(): lambda want: [owner(8080, 5)]}), \
                mock.patch.object(portproc, "port_in_use", return_value=True) as probe:
            occ, _ = portproc.occupancy([8080, 8081, 8082], skip_probe={8082}, fresh=True)
        self.assertEqual(sorted(occ), [8080, 8081])
        self.assertIsNone(occ[8081][0]["pid"])
        self.assertEqual([c[0][0] for c in probe.call_args_list], [8081])


class Kill(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(portproc, "FORCE_WAIT", 0.3)
        p.start()
        self.addCleanup(p.stop)

    def test_validation(self):
        for port, pid in [("x", 5), (True, 5), (0, 5), (70000, 5), (80, -1), (80, 0), (80, None), (80, 1.5)]:
            with self.assertRaises(portproc.KillError) as cm:
                portproc.kill(port, pid)
            self.assertEqual(cm.exception.code, "invalid", (port, pid))

    def test_refuses_self_system_and_protected(self):
        with mock.patch.object(portproc.os, "kill") as k, mock.patch.object(portproc, "find") as f:
            for pid, code in [(os.getpid(), "self"), (1, "protected")]:
                with self.assertRaises(portproc.KillError) as cm:
                    portproc.kill(8080, pid)
                self.assertEqual(cm.exception.code, code)
            with self.assertRaises(portproc.KillError) as cm:
                portproc.kill(8080, 4242, protected={4242: "pfm 터널"})
            self.assertEqual((cm.exception.code, str(cm.exception)), ("protected", "pfm 터널"))
            k.assert_not_called()
            f.assert_not_called()

    def test_refuses_stale_pid(self):
        with mock.patch.object(portproc.os, "kill") as k, \
                mock.patch.object(portproc, "find", return_value={8080: [owner(8080, 999)]}) as f:
            with self.assertRaises(portproc.KillError) as cm:
                portproc.kill(8080, 1234)
        self.assertEqual(cm.exception.code, "stale")
        self.assertTrue(f.call_args.kwargs.get("fresh"))  # re-checked, not from the poll cache
        k.assert_not_called()

    def posix(self, kill_side_effect=None, dies_on=(signal.SIGTERM,), force=False):
        state = {"dead": False}

        def os_kill(pid, sig):
            if kill_side_effect:
                raise kill_side_effect
            if sig in dies_on:
                state["dead"] = True

        def find(ports, fresh=False):
            return {} if state["dead"] else {8080: [owner(8080, 1234)]}
        with mock.patch.object(portproc, "platform_key", return_value="linux"), \
                mock.patch.object(portproc.os, "kill", side_effect=os_kill) as k, \
                mock.patch.object(portproc, "find", side_effect=find):
            res = portproc.kill(8080, 1234, force=force, grace=0.3)
            return res, [c[0][1] for c in k.call_args_list if c[0][1]]  # signal 0 = liveness probe

    def test_graceful_first(self):
        res, sent = self.posix()
        self.assertEqual(sent, [signal.SIGTERM])
        self.assertEqual((res["ok"], res["forced"], res["name"], res["stillBusy"]), (True, False, "python3", False))

    def test_escalates_to_sigkill(self):
        res, sent = self.posix(dies_on=(signal.SIGKILL,))
        self.assertEqual(sent, [signal.SIGTERM, signal.SIGKILL])
        self.assertTrue(res["forced"])

    def test_exit_right_as_grace_ends_is_success(self):
        calls = []

        def os_kill(pid, sig):
            calls.append(sig)
            if sig == signal.SIGKILL:
                raise ProcessLookupError
        with mock.patch.object(portproc, "platform_key", return_value="linux"), \
                mock.patch.object(portproc.os, "kill", side_effect=os_kill), \
                mock.patch.object(portproc, "find", return_value={8080: [owner(8080, 1234)]}):
            res = portproc.kill(8080, 1234, grace=0.2)
        self.assertEqual([c for c in calls if c], [signal.SIGTERM, signal.SIGKILL])
        self.assertTrue(res["ok"])

    def test_force_flag_skips_sigterm(self):
        res, sent = self.posix(dies_on=(signal.SIGKILL,), force=True)
        self.assertEqual(sent, [signal.SIGKILL])

    def test_still_alive_after_sigkill(self):
        with self.assertRaises(portproc.KillError) as cm:
            self.posix(dies_on=())
        self.assertEqual(cm.exception.code, "alive")

    def lookup_fails_after_first(self, platform, run=None):
        """The first (pre-kill) lookup works, every later one fails."""
        calls = {"n": 0}

        def find(ports, fresh=False):
            calls["n"] += 1
            if calls["n"] > 1:
                raise portproc.PortProcError("ss 응답 없음 (5초)")
            return {8080: [owner(8080, 1234)]}
        patches = [mock.patch.object(portproc, "platform_key", return_value=platform),
                   mock.patch.object(portproc, "_alive", return_value=True),
                   mock.patch.object(portproc.os, "kill"),
                   mock.patch.object(portproc, "find", side_effect=find)]
        if run:
            patches.append(mock.patch.object(portproc, "_run", side_effect=run))
        mocks = [p.start() for p in patches]
        self.addCleanup(lambda: [p.stop() for p in patches])
        with self.assertRaises(portproc.KillError) as cm:
            portproc.kill(8080, 1234, grace=0.3)
        self.assertEqual(cm.exception.code, "lookup")
        self.assertGreater(calls["n"], 2)  # it did keep trying during the grace period
        return mocks[2]

    def test_lookup_failure_never_forces_posix(self):
        k = self.lookup_fails_after_first("linux")
        self.assertEqual([c[0][1] for c in k.call_args_list], [signal.SIGTERM])  # no SIGKILL

    def test_lookup_failure_never_forces_windows(self):
        cmds = []

        def run(cmd, timeout=None):
            cmds.append(cmd[1:])
            return done("", 0)  # graceful taskkill accepted, process keeps running
        self.lookup_fails_after_first("win32", run)
        self.assertEqual(cmds, [["/PID", "1234"]])  # no taskkill /F

    def test_force_flag_still_rechecks_owner(self):
        calls = {"n": 0}

        def find(ports, fresh=False):
            calls["n"] += 1
            if calls["n"] > 1:
                raise portproc.PortProcError("lsof 실패")
            return {8080: [owner(8080, 1234)]}
        with mock.patch.object(portproc, "platform_key", return_value="linux"), \
                mock.patch.object(portproc, "_alive", return_value=True), \
                mock.patch.object(portproc.os, "kill") as k, \
                mock.patch.object(portproc, "find", side_effect=find):
            with self.assertRaises(portproc.KillError) as cm:
                portproc.kill(8080, 1234, force=True)
        self.assertEqual(cm.exception.code, "lookup")
        k.assert_not_called()

    def test_grace_timeout_with_confirmed_owner_escalates(self):
        """Lookups failing during the grace period do not block escalation once a
        fresh check confirms the pid still holds the port."""
        state = {"dead": False}

        def os_kill(pid, sig):
            if sig == signal.SIGKILL:
                state["dead"] = True
        with mock.patch.object(portproc, "platform_key", return_value="linux"), \
                mock.patch.object(portproc, "_alive", side_effect=lambda pid: not state["dead"]), \
                mock.patch.object(portproc, "_released", side_effect=[False, True]), \
                mock.patch.object(portproc.os, "kill", side_effect=os_kill) as k, \
                mock.patch.object(portproc, "find", side_effect=lambda ports, fresh=False:
                                  {} if state["dead"] else {8080: [owner(8080, 1234)]}):
            res = portproc.kill(8080, 1234)
        self.assertEqual([c[0][1] for c in k.call_args_list], [signal.SIGTERM, signal.SIGKILL])
        self.assertTrue(res["forced"])

    def test_released_before_force_is_success(self):
        """Grace ran out, but by the pre-force check the pid has let go of the port."""
        seen = {"n": 0}

        def find(ports, fresh=False):
            seen["n"] += 1
            return {8080: [owner(8080, 1234)]} if seen["n"] == 1 else {8080: [owner(8080, 999)]}
        with mock.patch.object(portproc, "platform_key", return_value="linux"), \
                mock.patch.object(portproc, "_alive", return_value=True), \
                mock.patch.object(portproc, "_released", return_value=False), \
                mock.patch.object(portproc.os, "kill") as k, \
                mock.patch.object(portproc, "find", side_effect=find):
            res = portproc.kill(8080, 1234)
        self.assertEqual([c[0][1] for c in k.call_args_list], [signal.SIGTERM])
        self.assertEqual((res["ok"], res["forced"], res["stillBusy"]), (True, False, True))

    def test_permission_denied_and_gone(self):
        for exc, code in [(PermissionError(), "denied"), (ProcessLookupError(), "gone")]:
            with self.assertRaises(portproc.KillError) as cm:
                self.posix(kill_side_effect=exc)
            self.assertEqual(cm.exception.code, code)
            self.assertIn("python3 (PID 1234)", str(cm.exception))

    def windows(self, codes):
        """codes: taskkill exit code for (graceful, forced). The process dies on exit 0."""
        state = {"dead": False}

        def run(cmd, timeout=None):
            rc = codes[1] if "/F" in cmd else codes[0]
            if rc == 0:
                state["dead"] = True
            return done("", rc, "ERROR: Access is denied." if rc == 1 else "")
        with mock.patch.object(portproc, "platform_key", return_value="win32"), \
                mock.patch.object(portproc, "_run", side_effect=run) as r, \
                mock.patch.object(portproc, "find", side_effect=lambda ports, fresh=False:
                                  {} if state["dead"] else {8080: [owner(8080, 4321, "python.exe")]}):
            try:
                return portproc.kill(8080, 4321, grace=0.3)
            finally:
                self.cmds = [c[0][0][1:] for c in r.call_args_list]

    def test_windows_taskkill_then_force(self):
        res = self.windows((1, 0))  # console app: graceful taskkill refused, /F works
        self.assertEqual(self.cmds, [["/PID", "4321"], ["/PID", "4321", "/F"]])
        self.assertTrue(res["forced"])
        res = self.windows((0, 0))
        self.assertEqual(self.cmds, [["/PID", "4321"]])
        self.assertFalse(res["forced"])

    def test_windows_errors(self):
        with self.assertRaises(portproc.KillError) as cm:
            self.windows((128, 128))
        self.assertEqual(cm.exception.code, "gone")
        with self.assertRaises(portproc.KillError) as cm:
            self.windows((1, 1))
        self.assertEqual(cm.exception.code, "failed")
        self.assertIn("Access is denied", str(cm.exception))
        with mock.patch.object(portproc, "platform_key", return_value="win32"):
            with self.assertRaises(portproc.KillError) as cm:
                portproc.kill(445, 4)
        self.assertEqual(cm.exception.code, "protected")


# --------------------------------------------------------------------------
# live (Linux): a real listener in a child process
# --------------------------------------------------------------------------

CHILD = """
import signal, socket, sys, time
family, host, ignore_term = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
if ignore_term:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
try:
    s = socket.socket(socket.AF_INET6 if family == "6" else socket.AF_INET)
    s.bind((host, 0)); s.listen()
except OSError:
    print("nobind", flush=True); sys.exit(0)
print(s.getsockname()[1], flush=True)
time.sleep(60)
"""


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux only")
class LiveLinux(unittest.TestCase):
    def spawn(self, family="4", host="127.0.0.1", ignore_term=False):
        """A listener in a child process of this test; always reaped on cleanup."""
        try:
            child = subprocess.Popen([sys.executable, "-c", CHILD, family, host, "1" if ignore_term else "0"],
                                     stdout=subprocess.PIPE, text=True)
        except OSError as e:
            self.skipTest(f"cannot spawn: {e}")
        self.addCleanup(lambda: (child.poll() is None and child.kill(), child.wait(), child.stdout.close()))
        line = child.stdout.readline().strip()
        if not line.isdigit():
            self.skipTest(f"child could not listen on {host}")
        return child, int(line)

    def test_find_and_kill_child_listener(self):
        child, port = self.spawn()
        self.assertTrue(portproc._bind_fails(socket.AF_INET, "127.0.0.1", port))
        self.assertTrue(portproc.port_in_use(port))
        occ, _ = portproc.occupancy([port], fresh=True)
        self.assertEqual([e["pid"] for e in occ[port]], [child.pid])
        self.assertTrue(occ[port][0]["name"].startswith("python"))
        res = portproc.kill(port, child.pid)
        self.assertEqual((res["ok"], res["forced"]), (True, False))
        self.assertEqual(child.wait(5), -signal.SIGTERM)
        self.assertEqual(portproc.occupancy([port], fresh=True), ({}, None))

    def test_ipv6_loopback_listener_counts_as_busy(self):
        child, port = self.spawn("6", "::1")
        self.assertFalse(portproc._bind_fails(socket.AF_INET, "127.0.0.1", port))  # v4 side is free
        self.assertTrue(portproc.port_in_use(port))  # but ssh -L would still collide on ::1
        occ, _ = portproc.occupancy([port], fresh=True)
        self.assertEqual([(e["pid"], e["addr"]) for e in occ[port]], [(child.pid, "::1")])
        res = portproc.kill(port, child.pid)
        self.assertEqual((res["ok"], res["forced"]), (True, False))
        self.assertEqual(child.wait(5), -signal.SIGTERM)
        self.assertFalse(portproc.port_in_use(port))

    def test_sigterm_ignored_is_force_killed(self):
        child, port = self.spawn(ignore_term=True)
        res = portproc.kill(port, child.pid, grace=0.5)
        self.assertEqual((res["ok"], res["forced"], res["stillBusy"]), (True, True, False))
        self.assertEqual(child.wait(5), -signal.SIGKILL)
        self.assertFalse(portproc.port_in_use(port))

    def test_free_port_is_not_in_use(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        self.assertFalse(portproc.port_in_use(port))

    def test_own_listener_is_found_but_not_killable(self):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", 0))
            s.listen()
        except OSError as e:
            s.close()
            self.skipTest(f"cannot listen: {e}")
        self.addCleanup(s.close)
        port = s.getsockname()[1]
        self.assertEqual(portproc.find([port], fresh=True)[port][0]["pid"], os.getpid())
        with self.assertRaises(portproc.KillError) as cm:
            portproc.kill(port, os.getpid())
        self.assertEqual(cm.exception.code, "self")


# --------------------------------------------------------------------------
# pfm: HTTP API and the start error
# --------------------------------------------------------------------------

class PfmApi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import pfm
        from http.server import ThreadingHTTPServer
        cls.pfm = pfm
        cls.tmp = tempfile.TemporaryDirectory()
        cfg = Path(cls.tmp.name, "config")
        cfg.write_text("Host box\n  HostName 127.0.0.1\n")
        cls.app = pfm.App(Namespace(ssh="", ssh_config=str(cfg), data_dir=cls.tmp.name, port=0))
        # the handler checks Host against app.port, so learn the port first
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        cls.app.port = sock.getsockname()[1]
        sock.close()
        cls.server = ThreadingHTTPServer(("127.0.0.1", cls.app.port), pfm.make_handler(cls.app))
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.app.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.app.files.close_all()
        cls.tmp.cleanup()

    def call(self, method, path, body=None, headers=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers or {})
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    def test_ports_view(self):
        st, res = self.call("GET", f"/api/ports?ports={self.app.port},1-2")
        self.assertEqual(st, 200)
        me = res["ports"][str(self.app.port)][0]
        self.assertEqual((me["pid"], me.get("self")), (os.getpid(), True))
        self.assertEqual(self.call("GET", "/api/ports?ports=nope")[0], 400)
        self.assertEqual(self.call("GET", "/api/ports?ports=")[1], {"ports": {}, "note": None})

    def test_ports_view_size_cap(self):
        st, res = self.call("GET", "/api/ports?ports=1-65535")
        self.assertEqual(st, 400)
        self.assertIn("너무 많습니다", res["error"])
        st, res = self.call("GET", "/api/ports?ports=20000-20999")  # a full-size rule
        self.assertEqual(st, 200)
        self.assertIsInstance(res["ports"], dict)

    def test_kill_lookup_failure_is_503(self):
        with mock.patch.object(portproc, "find", side_effect=portproc.PortProcError("ss 응답 없음")):
            st, res = self.call("POST", "/api/ports/kill", {"port": 8080, "pid": 999999})
        self.assertEqual((st, res["code"]), (503, "lookup"))
        self.assertIn("확인할 수 없습니다", res["error"])

    def test_kill_validation(self):
        st, res = self.call("POST", "/api/ports/kill", {"port": 8080})
        self.assertEqual((st, res["code"]), (400, "invalid"))
        st, res = self.call("POST", "/api/ports/kill", [1, 2])
        self.assertEqual(st, 400)
        st, res = self.call("POST", "/api/ports/kill", {"port": self.app.port, "pid": os.getpid()})
        self.assertEqual((st, res["code"]), (403, "self"))
        with mock.patch.object(portproc, "find", return_value={}):
            st, res = self.call("POST", "/api/ports/kill", {"port": 8080, "pid": 999999})
        self.assertEqual((st, res["code"]), (409, "stale"))

    def test_kill_refuses_pfm_tunnel_ssh(self):
        t = self.app.mgr.get("box")
        t.procs = [mock.Mock(pid=424242)]
        try:
            st, res = self.call("POST", "/api/ports/kill", {"port": 8080, "pid": 424242})
        finally:
            t.procs = []
        self.assertEqual((st, res["code"]), (403, "protected"))
        self.assertIn("box", res["error"])

    def test_kill_keeps_host_guard(self):
        st, _ = self.call("POST", "/api/ports/kill", {"port": 8080, "pid": 5},
                          headers={"Origin": "http://evil.example"})
        self.assertEqual(st, 403)

    def test_start_error_names_the_owner(self):
        self.app.store.save_profile("box", {"rules": [{"local": "", "remote": "18080", "enabled": True}]})
        with mock.patch.object(self.pfm, "port_in_use", return_value=True), \
                mock.patch.object(portproc, "find", return_value={18080: [owner(18080, 1234)]}):
            st, res = self.call("POST", "/api/tunnels/box/start", {})
        self.assertEqual(st, 200)
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "로컬 포트가 이미 사용 중: 18080 (python3, PID 1234)")
        self.assertEqual([(e["port"], e["pid"], e["name"]) for e in res["busy"]], [(18080, 1234, "python3")])
        self.assertIn("PID 1234", self.app.mgr.get("box").message)


if __name__ == "__main__":
    unittest.main()
