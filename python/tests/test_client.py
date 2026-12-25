import http.client
import io
import json
import threading
import unittest
from email.message import Message
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from domscan import DomScan, DomScanAPIError, DomScanRateLimitError, __version__
from domscan._generated import ENDPOINTS


class DomScanClientTests(unittest.TestCase):
  def test_release_version(self):
    self.assertEqual(__version__, "0.3.0")

  def test_new_operations_are_generated(self):
    client = DomScan(api_key="dsk_test")

    self.assertTrue(callable(client.domain.get_domain_popularity))
    self.assertTrue(callable(client.intelligence.create_tech_scan_job))
    self.assertTrue(callable(client.meta.create_api_batch))
    self.assertEqual(sum(len(methods) for methods in ENDPOINTS.values()), 120)

  def test_decodes_problem_json(self):
    payload = DomScan._decode_payload(
      b'{"error":{"code":"INSUFFICIENT_CREDITS"}}',
      "application/problem+json",
    )

    self.assertEqual(payload["error"]["code"], "INSUFFICIENT_CREDITS")

  def test_accepts_an_empty_json_response(self):
    self.assertEqual(DomScan._decode_payload(b"", "application/json"), "")

  def test_preserves_malformed_json_as_text(self):
    self.assertEqual(DomScan._decode_payload(b"not json", "application/json"), "not json")

  def test_decodes_mixed_case_json_and_non_utf8_bytes_safely(self):
    payload = DomScan._decode_payload(
      b'{"ok":true}',
      "Application/Problem+JSON; charset=utf-8",
    )
    self.assertEqual(payload, {"ok": True})

    non_utf8 = DomScan._decode_payload(b"\xff\xfe bad gateway", "text/html")
    self.assertIn("bad gateway", non_utf8)

  def test_rejects_non_http_base_url_and_invalid_timeout(self):
    for bad_url in ("file:///etc/passwd", "ftp://example.com", "not-a-url", "https://"):
      with self.assertRaises(ValueError):
        DomScan(api_key="dsk_test", base_url=bad_url)

    for bad_timeout in (0, -1.0, float("nan"), float("inf")):
      with self.assertRaises(ValueError):
        DomScan(api_key="dsk_test", timeout=bad_timeout)

  def test_rejects_path_traversal_and_empty_path_parameters(self):
    client = DomScan(api_key="dsk_test", max_retries=0)
    with patch("domscan._client.urllib_request.urlopen") as transport:
      for malicious in ("", ".", "..", "../credits", "com\\credits", "com\r\nX-Test: 1"):
        with self.assertRaises(ValueError):
          client.domain.get_tld_detail(tld=malicious)
      transport.assert_not_called()

      resp = Mock()
      resp.__enter__ = Mock(return_value=resp)
      resp.__exit__ = Mock(return_value=False)
      resp.read.return_value = b'{"tld":"co.uk"}'
      resp.headers = Message()
      resp.headers["Content-Type"] = "application/json"
      transport.return_value = resp

      self.assertEqual(client.domain.get_tld_detail(tld="co.uk"), {"tld": "co.uk"})
      self.assertEqual(
        transport.call_args.args[0].full_url,
        "https://domscan.net/v1/tlds/co.uk",
      )

  def test_rejects_crlf_in_headers_and_credentials(self):
    with self.assertRaises(ValueError):
      DomScan(api_key="dsk_test\r\nX-Injected: 1")
    with self.assertRaises(ValueError):
      DomScan(api_key="dsk_test", headers={"X-Custom": "ok\r\nEvil: 1"})

    client = DomScan(api_key="dsk_test", max_retries=0)
    with patch("domscan._client.urllib_request.urlopen") as transport:
      with self.assertRaises(ValueError):
        client.meta.get_pricing_info(_idempotency_key="key\r\nInjected: 1")
      transport.assert_not_called()

  def test_strips_credentials_on_cross_origin_redirect(self):
    received_headers = {}

    class TargetHandler(BaseHTTPRequestHandler):
      def do_GET(self):
        received_headers.update({k.lower(): v for k, v in self.headers.items()})
        body = json.dumps({"ok": True}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

      def log_message(self, *_args):
        pass

    target_server = HTTPServer(("127.0.0.1", 0), TargetHandler)
    target_port = target_server.server_address[1]

    class RedirectHandler(BaseHTTPRequestHandler):
      def do_GET(self):
        self.send_response(302)
        self.send_header("Location", f"http://127.0.0.1:{target_port}/v1/pricing")
        self.end_headers()

      def log_message(self, *_args):
        pass

    redirect_server = HTTPServer(("127.0.0.1", 0), RedirectHandler)
    redirect_port = redirect_server.server_address[1]

    t1 = threading.Thread(target=target_server.handle_request, daemon=True)
    t2 = threading.Thread(target=redirect_server.handle_request, daemon=True)
    t1.start()
    t2.start()

    try:
      client = DomScan(
        api_key="dsk_super_secret",
        base_url=f"http://127.0.0.1:{redirect_port}",
        headers={"X-API-Key": "dsk_super_secret"},
        max_retries=0,
      )
      result = client.meta.get_pricing_info()
      self.assertEqual(result, {"ok": True})
      self.assertNotIn("authorization", received_headers)
      self.assertNotIn("x-api-key", received_headers)
    finally:
      t1.join(timeout=2)
      t2.join(timeout=2)
      target_server.server_close()
      redirect_server.server_close()

  def test_ignores_boolean_and_negative_retry_after_and_closes_http_error(self):
    headers = Message()
    headers["Content-Type"] = "application/json"
    body = io.BytesIO(
      json.dumps(
        {
          "error": {
            "type": "rate_limit_error",
            "code": "RATE_LIMITED",
            "message": "Slow down",
            "retryable": True,
            "retry_after": -5,
          }
        }
      ).encode("utf-8")
    )
    err = HTTPError("https://domscan.net/v1/value", 429, "Too Many", headers, body)
    err.close = Mock(wraps=err.close)

    with patch("domscan._client.urllib_request.urlopen", side_effect=err):
      client = DomScan(api_key="dsk_test", max_retries=0)
      with self.assertRaises(DomScanRateLimitError) as raised:
        client.domain.get_domain_value(domain="example.com")

    self.assertIsNone(raised.exception.retry_after)
    err.close.assert_called_once()

    bool_err = HTTPError(
      "https://domscan.net/v1/value",
      429,
      "Too Many",
      headers,
      io.BytesIO(
        json.dumps({"error": {"type": "rate_limit_error", "retry_after": True}}).encode("utf-8")
      ),
    )
    with patch("domscan._client.urllib_request.urlopen", side_effect=bool_err):
      with self.assertRaises(DomScanRateLimitError) as raised_bool:
        DomScan(api_key="dsk_test", max_retries=0).domain.get_domain_value(domain="example.com")
    self.assertIsNone(raised_bool.exception.retry_after)

  def test_wraps_http_client_and_os_transport_errors_and_retries_safe_get(self):
    transport = Mock(side_effect=http.client.RemoteDisconnected("peer closed"))
    with patch("domscan._client.urllib_request.urlopen", transport), patch(
      "domscan._client.time.sleep"
    ):
      client = DomScan(api_key="dsk_test", max_retries=1)
      with self.assertRaises(DomScanAPIError) as raised:
        client.meta.get_pricing_info()

    self.assertEqual(transport.call_count, 2)
    self.assertEqual(raised.exception.code, "SDK_NETWORK_ERROR")
    self.assertTrue(raised.exception.retryable)

  def test_skips_none_values_in_sequence_query_params(self):
    self.assertEqual(DomScan._serialize_query_value(["com", None, "io"]), "com,io")


if __name__ == "__main__":
  unittest.main()
