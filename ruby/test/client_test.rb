# frozen_string_literal: true

require "minitest/autorun"
require "socket"
require "domscan"

class DomScanRubyClientTest < Minitest::Test
  def test_inspect_redacts_api_key
    client = DomScan::Client.new(api_key: "dsk_super_secret")
    refute_includes client.inspect, "dsk_super_secret"
    assert_includes client.inspect, "[REDACTED]"
  end

  def test_rejects_non_http_base_url_and_crlf_headers
    assert_raises(ArgumentError) { DomScan::Client.new(base_url: "file:///etc/passwd") }
    assert_raises(ArgumentError) { DomScan::Client.new(api_key: "dsk_test\r\nEvil: 1") }
    assert_raises(ArgumentError) { DomScan::Client.new(headers: { "X-Test" => "ok\r\nEvil: 1" }) }
  end

  def test_rejects_path_traversal_and_encodes_spaces_with_percent20
    client = DomScan::Client.new(api_key: "dsk_test", base_url: "http://127.0.0.1:1")

    ["", ".", "..", "../credits", "com\\credits", "com\r\nX-Injected: 1"].each do |malicious|
      assert_raises(ArgumentError) { client.domain.get_tld_detail("tld" => malicious) }
    end

    # Capture path segment encoding via a local loopback socket
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    request_line = nil
    raw_headers = []

    thread = Thread.new do
      socket = server.accept
      request_line = socket.gets
      while (line = socket.gets) && line != "\r\n"
        raw_headers << line
      end
      body = '{"ok":true}'
      socket.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
      socket.close
    end

    local_client = DomScan::Client.new(api_key: "", base_url: "http://127.0.0.1:#{port}")
    local_client.domain.get_tld_detail("tld" => "co uk")
    thread.join(2)
    server.close

    assert_includes request_line, "GET /v1/tlds/co%20uk HTTP"
    refute_includes request_line, "co+uk"
    refute raw_headers.any? { |h| h.downcase.start_with?("authorization:") }
    refute raw_headers.any? { |h| h.downcase.start_with?("x-api-key:") }
  end

  def test_decodes_problem_json_and_preserves_structured_api_error
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]

    thread = Thread.new do
      socket = server.accept
      while (line = socket.gets) && line != "\r\n"
      end
      body = '{"error":{"code":"INSUFFICIENT_CREDITS","message":"Need more credits"}}'
      socket.write("HTTP/1.1 402 Payment Required\r\nContent-Type: application/problem+json; charset=utf-8\r\nX-Request-Id: req_rb_402\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
      socket.close
    end

    client = DomScan::Client.new(api_key: "dsk_test", base_url: "http://127.0.0.1:#{port}")
    error = assert_raises(DomScan::APIError) { client.domain.get_domain_value("domain" => "example.com") }
    thread.join(2)
    server.close

    assert_equal 402, error.status
    assert_equal "INSUFFICIENT_CREDITS", error.code
    assert_equal "Need more credits", error.message
    assert_equal "req_rb_402", error.request_id
  end
end
