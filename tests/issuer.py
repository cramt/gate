"""Loopback-only OIDC fixture. Signs ID tokens and verifies PKCE and client authentication."""
import base64
import hashlib
import json
import secrets
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

ISS = "https://id.test:9444"
CALLBACK = "https://app.test:9443/_gate/oidc/callback"
root = Path("/run/fixture")
key = serialization.load_pem_private_key((root / "server.key").read_bytes(), None)
transactions = {}
def enc(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")
def integer(n):
    return enc(n.to_bytes((n.bit_length()+7)//8, "big"))
def segment(obj):
    return enc(json.dumps(obj).encode())

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def answer(self, status, body, mime="application/json", headers=()):
        body = body.encode()
        self.send_response(status)
        self.send_header("content-type", mime)
        self.send_header("content-length", str(len(body)))
        for k,v in headers: self.send_header(k,v)
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        path = urlparse(self.path)
        q = parse_qs(path.query)
        if self.server.server_port == 8100:
            self.answer(200, self.headers.get("X-Gate-Subject","anonymous"), "text/plain")
        elif path.path == "/.well-known/openid-configuration":
            self.answer(200, json.dumps(dict(issuer=ISS,authorization_endpoint=ISS+"/authorize",token_endpoint=ISS+"/token",jwks_uri=ISS+"/keys",response_types_supported=["code"],subject_types_supported=["public"],id_token_signing_alg_values_supported=["RS256"])))
        elif path.path == "/keys":
            nums = key.public_key().public_numbers()
            self.answer(200,json.dumps({"keys":[dict(kty="RSA",kid="test",use="sig",alg="RS256",n=integer(nums.n),e=integer(nums.e))]}))
        elif path.path == "/authorize" and q.get("redirect_uri")==[CALLBACK] and q.get("code_challenge_method")==["S256"]:
            code=secrets.token_urlsafe(24)
            transactions[code]=q
            self.answer(302,"",headers=[("location", CALLBACK+"?"+urlencode({"code":code,"state":q["state"][0]}))])
        else: self.answer(404,"")
    def do_POST(self):
        q=parse_qs(self.rfile.read(int(self.headers["content-length"])).decode())
        code=q.get("code",[""])[0]
        tx=transactions.pop(code,None)
        if not tx or self.headers.get("Authorization") != "Basic "+base64.b64encode(b"gate:fixture-pass").decode() or enc(hashlib.sha256(q["code_verifier"][0].encode()).digest())!=tx["code_challenge"][0] or q.get("redirect_uri")!=[CALLBACK]:
            self.answer(400,"{}")
            return
        now=int(time.time())
        payload=dict(iss=ISS,sub="verified-operator",aud="gate",iat=now,exp=now+600,nonce=tx["nonce"][0],groups=["operators"])
        msg=segment(dict(alg="RS256",kid="test"))+"."+segment(payload)
        token=msg+"."+enc(key.sign(msg.encode(),padding.PKCS1v15(),hashes.SHA256()))
        self.answer(200,json.dumps(dict(access_token="fixture",token_type="Bearer",id_token=token)))

httpd=ThreadingHTTPServer(("127.0.0.1",8100), Handler)
threading.Thread(target=httpd.serve_forever,daemon=True).start()
tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(root/"server.pem",root/"server.key")
server=ThreadingHTTPServer(("127.0.0.1",9444),Handler)
server.socket=tls.wrap_socket(server.socket,server_side=True)
server.serve_forever()
