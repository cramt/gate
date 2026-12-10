import http.client
import pathlib
import ssl
import time

p = pathlib.Path("/run")
context = ssl.create_default_context(cafile="/run/pebble-root.pem")
conn = http.client.HTTPSConnection(
    "app.example.test", 9443, context=context, timeout=10
)
conn.request("GET", "/")
r = conn.getresponse()
assert r.status == 204
r.read()
sock = conn.sock
assert sock is not None
(p / "held").touch()
for _ in range(120):
    if (p / "rotated").exists():
        break
    conn.request("GET", "/")
    r = conn.getresponse()
    assert r.status == 204
    r.read()
    assert conn.sock is sock
    time.sleep(1)
else:
    raise RuntimeError("renewal timed out")
conn.request("GET", "/")
r = conn.getresponse()
assert r.status == 204 and conn.sock is sock
(p / "survived").touch()
