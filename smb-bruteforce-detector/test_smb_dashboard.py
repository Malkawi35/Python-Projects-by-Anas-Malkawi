"""Dashboard tests; run with python -m unittest -v test_smb_dashboard."""
import http.client
import json
import threading
import unittest
from unittest.mock import patch

import smb_bruteforce_detector as detector
import smb_dashboard as dashboard

HEADER = "TimeCreated,Account,SourceIP,LogonType\n"
EVENT = HEADER + "2025-11-01 09:00:00,user,192.0.2.1,3\n"


class ScanTests(unittest.TestCase):
    def test_sample_matches_original_engine(self):
        result = dashboard.run_scan({"mode": "sample"})
        events = detector.filter_events(detector.load_failed_logins_csv(str(dashboard.ROOT / "sample_failed_logons.csv")), None)
        self.assertEqual(result["events"], events)
        self.assertEqual(result["findings"], detector.detect_brute_force(events, 3))
        self.assertEqual((result["collected"], result["analyzed"], result["exit_code"]), (11, 9, 2))
        self.assertEqual((result["unique_ips"], result["unique_accounts"]), (5, 5))

    def test_threshold_and_window(self):
        result = dashboard.run_scan({"mode": "sample", "threshold": 5, "window": 1})
        self.assertEqual(result["analyzed"], 1)
        self.assertEqual(result["status"], "clear")

    def test_csv_success(self):
        self.assertEqual(dashboard.run_scan({"mode": "csv", "csv": EVENT})["exit_code"], 0)

    def test_bom_csv(self):
        self.assertEqual(dashboard.run_scan({"mode": "csv", "csv": "\ufeff" + EVENT})["analyzed"], 1)

    def test_valid_empty_csv(self):
        r = dashboard.run_scan({"mode": "csv", "csv": HEADER})
        self.assertEqual((r["status"], r["analyzed"]), ("clear", 0))

    def test_malformed_csv_fails(self):
        with self.assertRaises(detector.LogCollectionError):
            dashboard.run_scan({"mode": "csv", "csv": "bad,data\n"})

    def test_invalid_settings(self):
        for request in ({"mode":"other"}, {"mode":"sample","threshold":0},
                        {"mode":"sample","threshold":True}, {"mode":"sample","window":-1},
                        {"mode":"live","max_events":10001}, {"mode":"csv","csv":None}, []):
            with self.subTest(request=request), self.assertRaises(dashboard.InputError):
                dashboard.run_scan(request)

    def test_oversize_csv(self):
        with self.assertRaises(dashboard.InputError):
            dashboard.run_scan({"mode":"csv","csv":"a"*(dashboard.MAX_CSV_BYTES+1)})

    def test_live_access_denied(self):
        with patch.object(detector, "check_admin", return_value=False):
            with self.assertRaises(detector.LogCollectionError):
                dashboard.run_scan({"mode":"live"})

    def test_live_uses_engine(self):
        events = detector._parse_csv_text(EVENT)
        with patch.object(detector, "check_admin", return_value=True), patch.object(detector,"fetch_failed_logins_live",return_value=events) as fetch:
            r = dashboard.run_scan({"mode":"live","max_events":50})
            fetch.assert_called_once_with(50)
            self.assertEqual(r["events"], events)

    def test_live_failure_propagates(self):
        with patch.object(detector,"check_admin",return_value=True), patch.object(detector,"fetch_failed_logins_live",side_effect=detector.LogCollectionError("log access failed")):
            with self.assertRaises(detector.LogCollectionError):
                dashboard.run_scan({"mode":"live"})


class HTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = dashboard.DashboardServer(0)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def request(self, method, path, body=None, **overrides):
        headers = {"Origin":self.server.origin,"X-Scan-Token":self.server.token,"Content-Type":"application/json"}
        headers.update(overrides)
        conn = http.client.HTTPConnection("127.0.0.1",self.server.server_port,timeout=5)
        try:
            conn.request(method,path,json.dumps(body) if body is not None else None,headers)
            response = conn.getresponse()
            return response.status,dict(response.getheaders()),response.read()
        finally:
            conn.close()

    def test_local_page_and_security_headers(self):
        code, headers, body = self.request("GET","/")
        self.assertEqual(code,200)
        self.assertEqual(headers["Cache-Control"],"no-store")
        self.assertIn("frame-ancestors 'none'",headers["Content-Security-Policy"])
        self.assertIn(self.server.token.encode(),body)

    def test_sample_endpoint(self):
        code,_,body = self.request("POST","/api/scan",{"mode":"sample"})
        self.assertEqual(code,200)
        self.assertEqual(json.loads(body)["exit_code"],2)

    def test_failed_collection_does_not_return_success(self):
        code,_,body = self.request("POST","/api/scan",{"mode":"csv","csv":"bad"})
        error=json.loads(body)
        self.assertEqual((code,error["status"],error["exit_code"]),(422,"error",1))
        self.assertNotIn("events",error)

    def test_wrong_origin(self):
        code,_,_=self.request("POST","/api/scan",{"mode":"sample"},Origin="https://example.invalid")
        self.assertEqual(code,403)

    def test_wrong_token(self):
        code,_,_=self.request("POST","/api/scan",{"mode":"sample"},**{"X-Scan-Token":"wrong"})
        self.assertEqual(code,403)

    def test_bad_host(self):
        code,_,_=self.request("GET","/",Host="example.invalid")
        self.assertEqual(code,403)

    def test_no_arbitrary_file_serving(self):
        code,_,_=self.request("GET","/sample_failed_logons.csv")
        self.assertEqual(code,404)

    def test_wrong_content_type(self):
        code,_,_=self.request("POST","/api/scan",{"mode":"sample"},**{"Content-Type":"text/plain"})
        self.assertEqual(code,415)


if __name__ == "__main__":
    unittest.main()
