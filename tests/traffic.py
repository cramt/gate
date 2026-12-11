"""Exercise the host-facing transports and application contracts inside the VM."""

import base64, hashlib, http.client, json, os, socket, ssl, subprocess, time


ctx = ssl.create_default_context(cafile="/run/fixture/ca.pem")


def get(path, headers=None, host="app.test"):
    c = http.client.HTTPSConnection(host, 9443, context=ctx, timeout=5)
    c.request("GET", path, headers=headers or {})
    r = c.getresponse()
    return c, r


# The same alias names different canonical hosts on two disjoint listeners.
for port, canonical, advertisement in [
    (9443, "legacy.test:9443", 'h3=":9443"; ma=86400'),
    (9446, "alternate.test:9446", None),
]:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as tcp:
        with ctx.wrap_socket(tcp, server_hostname="alias.test") as tls:
            tls.sendall(f"GET /x HTTP/1.1\r\nHost: alias.test:{port}\r\nConnection: close\r\n\r\n".encode())
            response = http.client.HTTPResponse(tls)
            response.begin()
            assert response.status == 308
            assert response.getheader("Location") == f"https://{canonical}/x"
            assert response.getheader("Alt-Svc") == advertisement

# The canonical authority can use a different port than the TCP socket.
# Exercise both a local reply and an upstream response on that listener.
for path, status in [("/api", 401), ("/strip/inspect", 200)]:
    c = http.client.HTTPSConnection("app.test", 9446, context=ctx, timeout=5)
    c.request("GET", path, headers={"Host": "APP.TEST:9443"})
    r = c.getresponse()
    assert r.status == status and r.getheader("Alt-Svc") is None
    c.close()

# A fresh handshake must consult the certificate resolver even after rotation.
for version in [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3]:
    client = ssl.create_default_context(cafile="/run/fixture/ca.pem")
    client.minimum_version = client.maximum_version = version
    previous = None
    for _ in range(2):
        with socket.create_connection(("app.test", 9443), timeout=5) as tcp:
            with client.wrap_socket(tcp, server_hostname="app.test", session=previous) as tls:
                tls.sendall(b"GET /api HTTP/1.1\r\nHost: app.test:9443\r\nConnection: close\r\n\r\n")
                response = http.client.HTTPResponse(tls)
                response.begin()
                assert response.status == 401
                response.read()
                assert not tls.session_reused
                previous = tls.session
                assert not previous.has_ticket

c, r = get("/api", {"Host": "legacy.test:9443"})
assert r.status == 421
c.close()

for pool in ["trusted", "wrong-name", "wrong-ca"]:
    c, r = get("/" + pool + "/.well-known/openid-configuration")
    if pool == "trusted":
        assert r.status == 200 and json.load(r)["issuer"] == "https://id.test:9444"
    else:
        assert 500 <= r.status < 600, (pool, r.status)
    c.close()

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
