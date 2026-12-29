"""Isolated Linux interoperability lab. No host networking, no persistent secrets."""
import base64
import contextlib
import http.client
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import struct
import subprocess as sp
import tarfile
import threading
import time
import uuid
import zipfile

os.umask(0o077)
signal.alarm(180)
IP = "11.0.0.1"
HOST = "origin.example"
offline = threading.Event()
sp.run(["ip", "addr", "add", IP + "/32", "dev", "lo"], check=True)
with tarfile.open("/input/sing-box-1.14.12-linux-amd64-musl.tar.gz") as archive:
    Path("sing-box").write_bytes(archive.extractfile("sing-box-1.14.12-linux-amd64-musl/sing-box").read())
with zipfile.ZipFile("/input/xray-25.zip") as archive:
    Path("xray").write_bytes(archive.read("xray"))
with zipfile.ZipFile("/input/Xray-linux-64.zip") as archive:
    Path("xray26").write_bytes(archive.read("xray"))
for file in ("sing-box", "xray", "xray26"):
    os.chmod(file, 0o700)
rr = "/input/x86_64-unknown-linux-musl"
uid = str(uuid.uuid4())
password = secrets.token_hex(20)
salt = secrets.token_hex(16)
ss_key = base64.b64encode(secrets.token_bytes(16)).decode()
short_id = secrets.token_hex(8)
keys = sp.check_output(["./xray", "x25519"], text=True).splitlines()
priv, pub = [line.split(": ", 1)[1] for line in keys[:2]]


def openssl(args):
    sp.run(["openssl", *args.split()], check=True, stderr=sp.DEVNULL)


openssl("req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -x509 -keyout ca.key -out ca-certificates.crt -days 1 -subj /CN=lab -addext keyUsage=critical,keyCertSign,cRLSign")
openssl("req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout tls.key -out tls.csr -subj /CN=" + HOST)
Path("ext").write_text(f"subjectAltName=IP:{IP},DNS:{HOST}\nextendedKeyUsage=serverAuth\n")
openssl("x509 -req -in tls.csr -CA ca-certificates.crt -CAkey ca.key -CAcreateserial -extfile ext -days 1 -out tls.crt")
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("tls.crt", "tls.key")
ctx.set_alpn_protocols(["h2","http/1.1"])
# Acknowledge the configured SNI in TLS 1.3 EncryptedExtensions.
ctx.sni_callback = lambda stream, name, context: None
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
legacy = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
legacy.load_cert_chain("tls.crt", "tls.key")
legacy.set_ecdh_curve("X25519")
legacy.set_alpn_protocols(["h2", "http/1.1"])
os.environ["RILLROUTE_INTEROP_TRACE"] = "1"
tls = dict(enabled=True, certificate_path="tls.crt", key_path="tls.key", alpn=["h3"])
cipher = "2022-blake3-aes-128-gcm"
inbounds = [
    dict(type="hysteria2", listen_port=4101, users=[dict(password=password)],
         obfs=dict(type="salamander", password=salt), tls=tls),
    dict(type="tuic", listen_port=4102, users=[dict(uuid=uid, password=password)], tls=tls),
    dict(type="shadowsocks", listen_port=4103, method=cipher, password=ss_key),
]
for entry in inbounds:
    entry.update(listen=IP, tag=entry["type"])
Path("sing.json").write_text(json.dumps(dict(inbounds=inbounds)))
flow = "xtls-rprx-vision"
reality = dict(target=IP+":4443", serverNames=[HOST], privateKey=priv, shortIds=[short_id])
xray = dict(inbounds=[dict(listen=IP, port=4104, protocol="vless",
            settings=dict(clients=[dict(id=uid, flow=flow)], decryption="none"),
            streamSettings=dict(network="tcp", security="reality", realitySettings=reality))],
            outbounds=[dict(protocol="freedom")])
Path("x.json").write_text(json.dumps(xray))
clients = [
    dict(type="hysteria2", password=password, obfs="salamander", **{"obfs-password": salt}),
    dict(type="tuic", uuid=uid, password=password, **{"udp-relay-mode": "native"}),
    dict(type="ss", cipher=cipher, password=ss_key),
    dict(type="vless", tls=True, uuid=uid, flow=flow, **{"client-fingerprint": "chrome",
         "reality-opts": {"public-key": pub, "short-id": short_id}}),
]


def exact(s, size):
    data = bytearray()
    while len(data) < size:
        chunk = s.recv(size-len(data))
        if not chunk:
            raise EOFError("unexpected EOF")
        data.extend(chunk)
    return bytes(data)


def frame(data):
    return struct.pack("!H", len(data)) + data


def spawn(fn, *args):
    threading.Thread(target=fn, args=args, daemon=True).start()


def connection(conn, port):
    with contextlib.suppress(OSError, EOFError), conn:
        conn.settimeout(6)
        if port == 4200:
            conn.sendall(exact(conn,128))
            return
        with (legacy if port == 4443 else ctx).wrap_socket(conn, server_side=True) as s:
            if port in (4443, 4445):
                s.recv(4096)
            elif port == 8443:
                for _ in range(3):
                    line = bytearray()
                    while not line.endswith(b"\r\n\r\n"):
                        assert len(line) < 2048
                        line.extend(exact(s, 1))
                    assert line.startswith(b"POST /echo HTTP/1.1\r\n")
                    size = int(line.split(b"Content-Length: ")[1].split(b"\r")[0])
                    assert 65536 < size < 300000
                    data = exact(s, size)
                    s.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n".encode())
                    for i in range(0, size, 11321):
                        s.sendall(data[i:i+11321])
                s.unwrap()
            elif port == 853:
                q = exact(s, int.from_bytes(exact(s, 2), "big"))
                answer = bytes.fromhex("c00c000100010000003c00040b000001")
                s.sendall(frame(q[:2]+bytes.fromhex("81800001000100000000")+q[12:]+answer))
            elif port == 4444:
                if offline.is_set():
                    return
                s.recv(4096)
                body = b"payload:\n  - " + secrets.token_hex(6).encode() + b".example\n"
                s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: "+str(len(body)).encode()+b"\r\nConnection: close\r\n\r\n"+body)
                s.unwrap()


def listen(port, udp=False):
    with socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((IP, port))
        if not udp:
            s.listen()
        while True:
            if udp:
                data, addr = s.recvfrom(4096)
                s.sendto(data, addr)
            else:
                spawn(connection, s.accept()[0], port)


@contextlib.contextmanager
def process(*args):
    with open("trace", "wb") if args[0] == rr else contextlib.nullcontext() as log, \
            sp.Popen(args, stdout=sp.DEVNULL, stderr=log) as proc:
        try:
            if args[0] == rr:
                # The mixed listener starts before the controller. Wait for both.
                for _ in range(300):
                    if proc.poll() is not None or b" ready\n" in Path("trace").read_bytes():
                        break
                    time.sleep(0.05)
                else:
                    raise TimeoutError("RillRoute readiness")
            else:
                time.sleep(0.6)
            if proc.poll() is not None:
                raise RuntimeError(args[0]+" startup")
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=8)


def echo(udp, https=False):
    payload = secrets.token_bytes(128)
    target = b"\x01"+socket.inet_aton(IP)+struct.pack("!H", 8443 if https else 4200)
    with socket.create_connection(("127.0.0.1", 7890), timeout=8) as s:
        s.sendall(b"\x05\x01\x00")
        assert exact(s, 2) == b"\x05\x00"
        s.sendall(b"\x05"+bytes([3 if udp else 1])+b"\x00"+(b"\x01"+bytes(6) if udp else target))
        header = exact(s, 4)
        assert header[:2] == b"\x05\x00", "SOCKS request rejected"
        addr = socket.inet_ntoa(exact(s, 4)), int.from_bytes(exact(s, 2), "big")
        if https:
            client = ssl.create_default_context(cafile="ca-certificates.crt")
            client.minimum_version = ssl.TLSVersion.TLSv1_3
            with client.wrap_socket(s, server_hostname=HOST) as stream:
                assert stream.version() == "TLSv1.3"
                for size in (65537, 131101, 262147):
                    data = secrets.token_bytes(size)
                    stream.sendall(f"POST /echo HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: {size}\r\n\r\n".encode())
                    for i in range(0, size, 7907):
                        stream.sendall(data[i:i+7907])
                    response = http.client.HTTPResponse(stream)
                    response.begin()
                    assert response.status == 200 and response.read() == data
                stream.unwrap().close()
        elif udp:
            with socket.socket(type=socket.SOCK_DGRAM) as u:
                u.settimeout(8)
                packet = bytes(3)+target+payload
                u.sendto(packet, addr)
                assert u.recv(4096) == packet
        else:
            s.sendall(payload)
            assert exact(s, len(payload)) == payload


def operations():
    config = {"mixed-port": 7890, "external-controller": "127.0.0.1:9090",
              "secret": password, "rules": ["MATCH,DIRECT"],
              "dns": dict(enable=True, listen="127.0.0.1:5353", nameserver=["tls://"+IP]),
              "rule-providers": {"list": dict(type="http", url=f"https://{IP}:4444/list")}}
    Path("config.yaml").write_text(json.dumps(config))
    with process(rr) as proc:
        q = secrets.token_bytes(2)+bytes.fromhex("01000001000000000000")+b"\x03dot\x07example\x00\x00\x01\x00\x01"
        with socket.socket(type=socket.SOCK_DGRAM) as u:
            u.settimeout(8)
            u.sendto(q, ("127.0.0.1", 5353))
            data = u.recv(2048)
            assert data[:2] == q[:2] and data.endswith(socket.inet_aton(IP))
        print("PASS DoT")
        for _ in range(50):
            if list(Path("providers").glob("?"*64)):
                break
            time.sleep(0.1)
        cache, = Path("providers").glob("?"*64)
        before = cache.read_bytes()
        client = http.client.HTTPConnection("127.0.0.1", 9090, timeout=8)
        client.request("PUT", "/providers/rules/list", headers={"Authorization": "Bearer "+password})
        assert client.getresponse().status == 200
        assert cache.read_bytes() != before
        offline.set()
        saved = cache.read_bytes()
        config["external-controller"] = "127.0.0.1:9091"
        Path("config.yaml").write_text(json.dumps(config))
        proc.send_signal(signal.SIGHUP)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", 9091), 0.1).close()
                break
            except OSError:
                time.sleep(0.05)
        assert proc.poll() is None
        check_cached()
    with process(rr):
        check_cached()
        assert saved == cache.read_bytes()
    print("PASS automatic and manual provider persistence, offline HUP and restart")


def check_cached():
    client = http.client.HTTPConnection("127.0.0.1", 9091, timeout=8)
    client.request("GET", "/providers/rules", headers={"Authorization": "Bearer "+password})
    provider = json.loads(client.getresponse().read())["providers"]["list"]
    assert provider["ruleCount"] == 1 and provider["updatedAt"] > 0


for port in [4200, 4443, 4444, 4445, 8443, 853]:
    spawn(listen, port)
spawn(listen, 4200, True)
failures = []


def check(i, version="", group=""):
    client = clients[i]
    client.update(port=4101+i, name="peer", server=IP, udp=True, sni=HOST)
    Path("config.yaml").write_text(json.dumps({"mixed-port": 7890, "udp": True,
        "proxies": [client], "rules": ["MATCH,peer"]}))
    with process(rr):
        for case in (["TCP", "UDP", "HTTPS"] if group else ["TCP", "UDP"]):
            label = f"{client['type']} {version} {case}"
            try:
                offset = Path("trace").stat().st_size
                echo(case == "UDP", case == "HTTPS")
                trace = Path("trace").read_bytes()[offset:].decode()
                if group:
                    assert "interop: group "+group in trace, "wrong outer group"
                if case == "HTTPS":
                    for direction in ("read", "write"):
                        assert f"interop: vision {direction} direct" in trace, direction
                print("PASS", label, group)
            except Exception as error:
                print("FAIL", label, type(error).__name__, str(error))
                failures.append(label)
    if group:
        for line in Path("trace").read_text().splitlines():
            if line.startswith("RillRoute interop:"):
                print(line)


if __name__ == "__main__":
    with process("./sing-box", "run", "-c", "sing.json"):
        for i in range(3):
            check(i)
    for binary, version, target, group in [
            ("./xray", "25.6.8", 4443, "001d"),
            ("./xray26", "26.12.22", 4445, "11ec")]:
        reality["target"] = f"{IP}:{target}"
        Path("x.json").write_text(json.dumps(xray))
        with process(binary, "run", "-c", "x.json"):
            check(3, version, group)
    operations()
    if failures:
        raise SystemExit("Failed: "+", ".join(failures))
