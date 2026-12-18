import json
import socket
import ssl
import shutil
import subprocess
import tempfile
from pathlib import Path
import threading
import unittest
from unittest.mock import patch
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.request import urlopen, Request
from urllib.error import HTTPError
from scanner import parse_target, resolve_public, scan, request_headers
from server import Handler

class Fixture(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Set-Cookie", "session=fixture; HttpOnly; Secure; SameSite=Lax")
        self.end_headers()
    def log_message(self, *args): pass

class ScannerTests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(parse_target("example.com/path?q=secret#fragment"), ("https","example.com",443,"/path"))
        for url in ("file:///etc/passwd","https://user@example.com","http://example.com:8080","http://example.com/\n","http://example.com\\bad"):
            with self.subTest(url=url), self.assertRaises(ValueError): parse_target(url)
    def test_blocks_private_addresses(self):
        for address in ("127.0.0.1","10.0.0.1","169.254.169.254","192.168.1.1","::1","::ffff:127.0.0.1","224.0.0.1"):
            with self.subTest(address=address), patch("scanner.socket.getaddrinfo",return_value=[(0,0,0,"",(address,80))]):
                with self.assertRaises(ValueError): resolve_public("example.com",80)
    def test_mixed_dns_rejected(self):
        with patch("scanner.socket.getaddrinfo",return_value=[(0,0,0,"",("8.8.8.8",443)),(0,0,0,"",("127.0.0.1",443))]):
            with self.assertRaises(ValueError): resolve_public("example.com",443)
    def test_assessment(self):
        def requester(*args):
            return 200,[("Strict-Transport-Security","max-age=31536000"),("Content-Security-Policy","default-src 'self'; frame-ancestors 'none'"),("X-Content-Type-Options","nosniff"),("Referrer-Policy","no-referrer"),("Permissions-Policy","camera=()")],{"version":"TLSv1.3","expires":"Jan 1 2030"}
        result=scan("https://example.com",lambda *a:["8.8.8.8"],requester)
        self.assertEqual(result["score"],100)
        self.assertEqual(result["status"],200)
    def test_real_http_response_on_fixture(self):
        # Only test harness invokes the low-level request function against localhost.
        with ThreadingHTTPServer(("127.0.0.1",0),Fixture) as fixture:
            worker=threading.Thread(target=fixture.serve_forever,daemon=True);worker.start()
            try:
                status,headers,tls=request_headers("http","example.com",fixture.server_port,"/","127.0.0.1")
                self.assertEqual(status,200)
                self.assertIn(("X-Content-Type-Options","nosniff"),headers)
                self.assertIsNone(tls)
            finally: fixture.shutdown();worker.join()
    @unittest.skipUnless(shutil.which("openssl"), "Optional OpenSSL fixture unavailable")
    def test_real_tls_response_on_fixture(self):
        with tempfile.TemporaryDirectory() as directory:
            cert, key = Path(directory)/"cert.pem", Path(directory)/"key.pem"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes",
                            "-keyout",str(key),"-out",str(cert),"-days","1",
                            "-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost"],
                           check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            server_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.load_cert_chain(cert,key)
            client_context=ssl.create_default_context(cafile=str(cert))
            with ThreadingHTTPServer(("127.0.0.1",0),Fixture) as fixture:
                fixture.socket=server_context.wrap_socket(fixture.socket,server_side=True)
                worker=threading.Thread(target=fixture.serve_forever,daemon=True);worker.start()
                try:
                    with patch("scanner.ssl.create_default_context",return_value=client_context):
                        status,headers,tls=request_headers("https","localhost",fixture.server_port,"/","127.0.0.1")
                        self.assertEqual(status,200)
                        self.assertTrue(tls["version"].startswith("TLS"))
                        self.assertTrue(tls["expires"])
                finally: fixture.shutdown();worker.join()
    def test_connection_failure(self):
        def failure(*a): raise socket.timeout()
        with self.assertRaisesRegex(ValueError,"No grade"): scan("https://example.com",lambda *a:["8.8.8.8"],failure)

class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True);cls.thread.start()
        cls.base=f"http://127.0.0.1:{cls.server.server_port}"
    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown();cls.server.server_close();cls.thread.join()
    def post(self,obj,origin=True):
        headers={"Content-Type":"application/json"}
        if origin: headers["Origin"]=self.base
        return urlopen(Request(self.base+"/api/scan",data=json.dumps(obj).encode(),headers=headers))
    def test_frontend(self):
        with urlopen(self.base) as resp:
            self.assertIn(b"Weeli-Secure",resp.read())
    def test_origin(self):
        with self.assertRaises(HTTPError) as cm: self.post({"url":"example.com"},False)
        self.assertEqual(cm.exception.code,403)
    def test_private_rejected(self):
        with self.assertRaises(HTTPError) as cm: self.post({"url":"http://127.0.0.1"})
        self.assertEqual(cm.exception.code,400)
    def test_invalid_payload(self):
        with self.assertRaises(HTTPError) as cm: self.post([])
        self.assertEqual(cm.exception.code,400)
    def test_successful_json(self):
        with patch("server.scan",return_value={"score":80,"findings":[]}):
            with self.post({"url":"example.com"}) as resp:
                self.assertEqual(json.load(resp)["score"],80)

if __name__=="__main__": unittest.main()
