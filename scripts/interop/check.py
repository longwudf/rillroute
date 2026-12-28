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
IP = "11.0.0.1"
HOST = "origin.example"
offline = threading.Event()
sp.run(["ip", "addr", "add", IP + "/32", "dev", "lo"], check=True)
with tarfile.open("/input/sing-box-1.14.12-linux-amd64-musl.tar.gz") as archive:
    Path("sing-box").write_bytes(archive.extractfile("sing-box-1.14.12-linux-amd64-musl/sing-box").read())
with zipfile.ZipFile("/input/xray-25.zip") as archive:
    Path("xray").write_bytes(archive.read("xray"))
for file in ("sing-box", "xray"):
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


openssl("req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -x509 -keyout ca.key -out ca-certificates.crt -days 1 -subj /CN=lab")
openssl("req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout tls.key -out tls.csr -subj /CN=" + HOST)
Path("ext").write_text(f"subjectAltName=IP:{IP},DNS:{HOST}\nextendedKeyUsage=serverAuth\n")
openssl("x509 -req -in tls.csr -CA ca-certificates.crt -CAkey ca.key -CAcreateserial -extfile ext -days 1 -out tls.crt")
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("tls.crt", "tls.key")
ctx.set_alpn_protocols(["h2","http/1.1"])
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
        with ctx.wrap_socket(conn, server_side=True) as s:
            if port == 4443:
                s.recv(4096)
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
    with sp.Popen(args, stdout=sp.DEVNULL) as proc:
        try:
            if args[0] == rr:
                for _ in range(100):
                    try:
                        socket.create_connection(("127.0.0.1",7890),0.1).close()
                        break
                    except OSError:
                        time.sleep(0.05)
            else:
                time.sleep(0.6)
            if proc.poll() is not None:
                raise RuntimeError(args[0]+" startup")
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=8)


def echo(udp):
    payload = secrets.token_bytes(128)
    target = b"\x01"+socket.inet_aton(IP)+struct.pack("!H", 4200)
    with socket.create_connection(("127.0.0.1", 7890), timeout=8) as s:
        s.sendall(b"\x05\x01\x00")
        assert exact(s, 2) == b"\x05\x00"
        s.sendall(b"\x05"+bytes([3 if udp else 1])+b"\x00"+(b"\x01"+bytes(6) if udp else target))
        header = exact(s, 4)
        assert header[:2] == b"\x05\x00", "SOCKS request rejected"
        addr = socket.inet_ntoa(exact(s, 4)), int.from_bytes(exact(s, 2), "big")
        if udp:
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
        proc.send_signal(signal.SIGHUP)
        time.sleep(0.3)
        assert proc.poll() is None
        check_cached()
    with process(rr):
        check_cached()
        assert saved == cache.read_bytes()
    print("PASS automatic and manual provider persistence, offline HUP and restart")


def check_cached():
    client = http.client.HTTPConnection("127.0.0.1", 9090, timeout=8)
    client.request("GET", "/providers/rules", headers={"Authorization": "Bearer "+password})
    provider = json.loads(client.getresponse().read())["providers"]["list"]
    assert provider["ruleCount"] == 1 and provider["updatedAt"] > 0


for port in [4200, 4443, 4444, 853]:
    spawn(listen, port)
spawn(listen, 4200, True)
failures = []
with process("./sing-box", "run", "-c", "sing.json"), process("./xray", "run", "-c", "x.json"):
    for i, client in enumerate(clients):
        client.update(port=4101+i, name="peer", server=IP, udp=True, sni=HOST)
        Path("config.yaml").write_text(json.dumps({"mixed-port": 7890, "udp": True,
            "proxies": [client], "rules": ["MATCH,peer"]}))
        with process(rr):
            for udp in (False, True):
                label = client["type"] + (" UDP" if udp else " TCP")
                try:
                    echo(udp)
                    print("PASS", label)
                except Exception as error:
                    print("FAIL", label, type(error).__name__, str(error))
                    failures.append(label)
    operations()
if failures:
    raise SystemExit("Failed: "+", ".join(failures))
