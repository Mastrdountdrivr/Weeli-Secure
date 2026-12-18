import json
import threading
import unittest
from types import SimpleNamespace
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from unittest.mock import patch
from remote_access import owner_and_host, port_in_use, create_remote_server, main

HOST = "demo-pc.example-tailnet.ts.net:8443"
LOGIN = "owner@example.invalid"

class StatusTests(unittest.TestCase):
    def test_status_running(self):
        status = {"BackendState":"Running","Self":{"DNSName":"DEMO-PC.example-tailnet.ts.net.","UserID":7},
                  "User":{"7":{"LoginName":LOGIN}}}
        self.assertEqual(owner_and_host(status,8443),(HOST,LOGIN))
        self.assertEqual(owner_and_host(status,443),(HOST.split(":")[0],LOGIN))
    def test_status_not_running(self):
        with self.assertRaises(ValueError): owner_and_host({"BackendState":"Stopped"},8443)
    def test_status_missing_identity(self):
        with self.assertRaises(ValueError): owner_and_host({"BackendState":"Running","Self":{"DNSName":"demo-pc.example-tailnet.ts.net."}},8443)
    def test_status_invalid_host(self):
        with self.assertRaises(ValueError): owner_and_host({"BackendState":"Running","Self":{"DNSName":"example.com."}},8443)
    def test_port_conflict(self):
        self.assertTrue(port_in_use({"TCP":{"8443":{"HTTPS":True}}},8443))
        self.assertTrue(port_in_use({"Foreground":{"session":{"Web":{"host.ts.net:8443":{}}}}},8443))
        self.assertFalse(port_in_use({"TCP":{"443":{"HTTPS":True}}},8443))
        self.assertFalse(port_in_use(None,8443))

class LauncherTests(unittest.TestCase):
    def setUp(self):
        self.status={"BackendState":"Running","Self":{"DNSName":"demo-pc.example-tailnet.ts.net.","UserID":7},"User":{"7":{"LoginName":LOGIN}}}
    def test_launches_private_foreground_serve(self):
        # Actual loopback HTTP server, fake Tailscale command, no live account.
        with patch("remote_access.find_tailscale",return_value="fake-tailscale"), \
             patch("remote_access.read_json",side_effect=[self.status,None]), \
             patch("remote_access.create_remote_server",side_effect=lambda port,host,login:create_remote_server(0,host,login)), \
             patch("remote_access.subprocess.run",return_value=SimpleNamespace(returncode=0)) as serve, \
             patch("sys.argv",["remote_access.py"]), redirect_stdout(StringIO()):
            self.assertEqual(main(),0)
            serve.assert_called_once_with(["fake-tailscale","serve","--https=8443","http://127.0.0.1:8000"])
    def test_conflict_does_not_start_proxy(self):
        with patch("remote_access.find_tailscale",return_value="fake-tailscale"), \
             patch("remote_access.read_json",side_effect=[self.status,{"TCP":{"8443":{"HTTPS":True}}}]), \
             patch("remote_access.subprocess.run") as serve, \
             patch("sys.argv",["remote_access.py"]), redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            main()
        serve.assert_not_called()

class ProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server=create_remote_server(0,HOST,LOGIN)
        cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True)
        cls.thread.start()
        cls.base=f"http://127.0.0.1:{cls.server.server_port}"
    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()
    def request(self, path="/", overrides=None, omit=(), obj=None, proxy=True):
        headers={"Host":HOST,"X-Forwarded-Host":HOST,"X-Forwarded-Proto":"https",
                 "Tailscale-User-Login":LOGIN} if proxy else {}
        if obj is not None:
            headers.update({"Origin":"https://"+HOST if proxy else self.base,"Content-Type":"application/json"})
        headers.update(overrides or {})
        for name in omit: headers.pop(name,None)
        return urlopen(Request(self.base+path,headers=headers,data=json.dumps(obj).encode() if obj is not None else None))
    def assert_rejected(self, **kwargs):
        with self.assertRaises(HTTPError) as cm: self.request(**kwargs)
        self.assertEqual(cm.exception.code,403)
    def test_private_dashboard(self):
        with self.request() as response:
            self.assertIn(b"Weeli-Secure",response.read())
    def test_proxy_rewritten_host(self):
        with self.request(overrides={"Host":self.base.removeprefix("http://")}) as response:
            self.assertEqual(response.status,200)
    def test_local_pc_still_works(self):
        with self.request(proxy=False) as response:
            self.assertEqual(response.status,200)
        with patch("server.scan",return_value={"score":90,"findings":[]}):
            with self.request("/api/scan",obj={"url":"https://example.com"},proxy=False) as response:
                self.assertEqual(json.load(response)["score"],90)
    def test_proxy_scan_same_origin(self):
        with patch("server.scan",return_value={"score":75,"status":200,"findings":[]}):
            with self.request("/api/scan",obj={"url":"https://example.com"}) as response:
                self.assertEqual(json.load(response)["score"],75)
    def test_reject_wrong_account(self):
        self.assert_rejected(overrides={"Tailscale-User-Login":"other@example.invalid"})
    def test_reject_missing_account(self):
        self.assert_rejected(omit=("Tailscale-User-Login",))
    def test_reject_funnel(self):
        self.assert_rejected(overrides={"Tailscale-Funnel-Request":"true"})
    def test_reject_wrong_origin(self):
        self.assert_rejected(path="/api/scan",overrides={"Origin":"https://evil.example"},obj={"url":"https://example.com"})
    def test_reject_missing_origin(self):
        self.assert_rejected(path="/api/scan",omit=("Origin",),obj={"url":"https://example.com"})
    def test_reject_wrong_forwarded_host(self):
        self.assert_rejected(overrides={"X-Forwarded-Host":"evil.example"})
    def test_reject_insecure_forwarded_protocol(self):
        self.assert_rejected(overrides={"X-Forwarded-Proto":"http"})
    def test_reject_bare_remote_host(self):
        self.assert_rejected(overrides={"Host":HOST},proxy=False)
    def test_reject_private_scan_target(self):
        with self.assertRaises(HTTPError) as cm:
            self.request("/api/scan",obj={"url":"http://127.0.0.1"})
        self.assertEqual(cm.exception.code,400)

if __name__=="__main__":
    unittest.main()
