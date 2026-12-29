"""Measure application echo goodput and RillRoute-only CPU/RSS in a network namespace."""
import concurrent.futures
import contextlib
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time

sys.path.insert(0, "/scripts/interop")
import check as lab

signal.alarm(900)
clock = time.perf_counter
client = ssl.create_default_context(cafile="ca-certificates.crt")
client.minimum_version = ssl.TLSVersion.TLSv1_3
tick = os.sysconf("SC_CLK_TCK")


def echo(conn, encrypted):
    with contextlib.suppress(OSError), conn:
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        conn.settimeout(60)
        stream = lab.ctx.wrap_socket(conn, server_side=True) if encrypted else conn
        with stream:
            while data := stream.recv(65536):
                stream.sendall(data)


def serve(port, encrypted):
    with socket.socket() as server:
        server.bind((lab.IP, port))
        server.listen(128)
        while True:
            lab.spawn(echo, server.accept()[0], encrypted)


def connect(encrypted):
    s = socket.create_connection(("127.0.0.1", 7890), 15)
    try:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.sendall(b"\x05\x01\x00")
        assert lab.exact(s, 2) == b"\x05\x00"
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(lab.IP) +
                  struct.pack("!H", 7001 if encrypted else 7000))
        assert lab.exact(s, 10)[:2] == b"\x05\x00"
        if encrypted:
            s = client.wrap_socket(s, server_hostname=lab.HOST)
            assert s.version() == "TLSv1.3"
        return s
    except BaseException:
        s.close()
        raise


def exchange(sock, data):
    sock.sendall(data)
    assert lab.exact(sock, len(data)) == data


def latency(encrypted):
    samples = []
    data = secrets.token_bytes(1)
    for i in range(105):
        start = clock()
        with connect(encrypted) as s:
            opened = clock()
            exchange(s, data)
            received = clock()
        if i >= 5:
            samples.append((opened - start, received - start))
    return [round(sorted(col)[index] * 1000, 3)
            for col in zip(*samples) for index in (49, 98)]


def rss(pid):
    status = Path(f"/proc/{pid}/status").read_text()
    return int(status.split("VmRSS:")[1].split()[0])


def cpu(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().split()
    return (int(fields[13]) + int(fields[14])) / tick


def load(pid, count, encrypted, light=False):
    data = secrets.token_bytes(1024 if light else 65536)
    start = threading.Event()
    stop = threading.Event()

    def pump(sock):
        start.wait()
        total = 0
        while not stop.is_set():
            exchange(sock, data)
            total += len(data)
            if light:
                stop.wait(0.02)
        assert total
        return total

    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(connect(encrypted)) for _ in range(count)]
        for s in sockets:
            exchange(s, data)
        with concurrent.futures.ThreadPoolExecutor(count) as pool:
            try:
                jobs = [pool.submit(pump, s) for s in sockets]
                begin_cpu = cpu(pid)
                begin = clock()
                start.set()
                peak = 0
                while clock() - begin < 3:
                    peak = max(peak, rss(pid))
                    time.sleep(0.05)
            finally:
                stop.set()
                start.set()
            total = sum(j.result() for j in jobs)
            elapsed = clock() - begin
            return [round(total / elapsed / 1e6, 2),
                    round((cpu(pid) - begin_cpu) / elapsed * 100, 1), peak]


def measure(label, index, encrypted=False):
    config = {"mixed-port": 7890, "rules": ["MATCH,DIRECT"]}
    if index is not None:
        peer = dict(lab.clients[index], port=4101+index, name="peer", server=lab.IP, sni=lab.HOST)
        config.update(proxies=[peer], rules=["MATCH,peer"])
    Path("config.yaml").write_text(json.dumps(config))
    print("measuring", label, file=sys.stderr)
    with lab.process(lab.rr) as proc:
        time.sleep(10)
        idle = rss(proc.pid)
        delays = latency(encrypted)
        single = load(proc.pid, 1, encrypted)
        multi = load(proc.pid, 8, encrypted)
        peaks = [load(proc.pid, n, encrypted, True)[2] for n in (32, 64)]
        time.sleep(10)
        settled = rss(proc.pid)
        if index == 3:
            trace = Path("trace").read_text()
            assert "group 11ec" in trace
            if encrypted:
                for direction in ("read", "write"):
                    assert trace.count(f"vision {direction} direct") >= 210
        row = dict(protocol=label, latency_ms=delays, single=single, multi=multi,
                   rss_kib=[idle, *peaks, settled])
        print(json.dumps(row))


lab.spawn(serve, 7000, False)
lab.spawn(serve, 7001, True)
print(json.dumps(dict(version=subprocess.check_output([lab.rr, "-v"], text=True).strip(),
                      binary_sha256=hashlib.sha256(Path(lab.rr).read_bytes()).hexdigest(),
                      kernel=platform.release(), cpus=len(os.sched_getaffinity(0)),
                      cpu=next((line.partition(":")[2].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                                if line.startswith("model name")), platform.machine()),
                      os=platform.freedesktop_os_release()["PRETTY_NAME"])))
lab.reality["target"] = lab.IP+":4445"
Path("x.json").write_text(json.dumps(lab.xray))
with lab.process("./sing-box", "run", "-c", "sing.json"), lab.process("./xray26", "run", "-c", "x.json"):
    measure("DIRECT", None)
    measure("SS-2022", 2)
    measure("Hysteria2+Salamander", 0)
    measure("TUIC v5", 1)
    measure("Vision TCP", 3)
    measure("Vision TLS 1.3", 3, True)
