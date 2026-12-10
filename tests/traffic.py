"""Exercise the host-facing transports and application contracts inside the VM."""

import base64, hashlib, http.client, json, os, ssl, subprocess, time


ctx = ssl.create_default_context(cafile="/run/fixture/ca.pem")


def get(path, headers=None, host="app.test"):
    c = http.client.HTTPSConnection(host, 9443, context=ctx, timeout=5)
    c.request("GET", path, headers=headers or {})
    r = c.getresponse()
    return c, r


expires = str(int(time.time()) + 120)
sig = (
    base64.urlsafe_b64encode(
        hashlib.md5(
            (expires + "/files/sample.txt" + "fixture-signing-key").encode()
        ).digest()
    )
    .decode()
    .rstrip("=")
)
c, r = get(
    "/files/sample.txt?filename=report.pdf&expires=" + expires + "&md5=" + sig,
    {"Range": "bytes=2-5"},
)
assert (r.status, r.read()) == (206, b"cdef")
assert r.getheader("Content-Disposition") == "attachment; filename*=UTF-8''report%2Epdf"
assert "h3=" in r.getheader("Alt-Svc", "")
c.close()
c, r = get("/files/sample.txt")
assert r.status == 403
c.close()
c, r = get("/strip/inspect?x=1")
assert json.load(r)["path"] == "/inspect?x=1"
c.close()
c, r = get("/inspect", host="legacy.test")
assert r.status == 302
c.close()
c, r = get(
    "/inspect",
    {
        "Cookie": "fixture-session=valid",
        "X-User": "unverified",
        "Authorization": "App fixture",
    },
    host="legacy.test",
)
legacy = json.load(r)
assert (
    r.status == 200
    and legacy["user"] == "test-user"
    and legacy["authorization"] == "App fixture"
    and "renewed=yes" in r.getheader("Set-Cookie")
)
c.close()
t = time.monotonic()
c, r = get("/events")
assert r.readline() == b"data: first\n" and time.monotonic() - t < 2
assert b"data: last" in r.read()
c.close()
c, r = get(
    "/ws",
    {
        "Upgrade": "websocket",
        "Connection": "Upgrade",
        "Sec-WebSocket-Key": base64.b64encode(os.urandom(16)).decode(),
        "Sec-WebSocket-Version": "13",
    },
)
assert r.status == 101 and r.fp.read(4) == bytes([0x81, 2]) + b"ok"
c.close()
c = http.client.HTTPConnection("app.test", 9443, timeout=5)
c.request("GET", "/hello?q=2")
r = c.getresponse()
assert (r.status, r.getheader("Location")) == (307, "https://app.test:9443/hello?q=2")
c.close()
data = b"body sent across QUIC" * 80
reply = subprocess.check_output(
    [
        "curl",
        "--http3-only",
        "--cacert",
        "/run/fixture/ca.pem",
        "-fsS",
        "--data-binary",
        "@-",
        "https://app.test:9443/echo",
    ],
    input=data,
)
assert reply == hashlib.sha256(data).hexdigest().encode(), reply
