use domscan_sdk::{DomScanClient, Params};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::thread;

fn spawn_one_shot_server(response: String) -> (String, thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("local addr");
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept connection");
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap_or(0);
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
        req
    });
    (format!("http://{}", addr), handle)
}

#[tokio::test]
async fn rejects_null_empty_and_traversal_path_params() {
    let client = DomScanClient::with_base_url(Some("dsk_test".into()), "http://127.0.0.1:1")
        .expect("valid loopback base URL");

    let bad_values = vec![
        Value::Null,
        json!(""),
        json!("."),
        json!(".."),
        json!("../credits"),
        json!("com\\credits"),
        json!("com\r\nX-Injected: 1"),
    ];

    for bad in bad_values {
        let mut params = Params::new();
        params.insert("tld".into(), bad.clone());
        let err = client
            .domain()
            .get_tld_detail(params)
            .await
            .expect_err(&format!("expected error for path param {bad}"));
        assert_eq!(err.status, 0);
    }

    let body = r#"{"tld":"co.uk"}"#;
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let (base_url, handle) = spawn_one_shot_server(resp);
    let ok_client = DomScanClient::with_base_url(Some("dsk_test".into()), base_url).unwrap();
    let mut params = Params::new();
    params.insert("tld".into(), json!("co.uk"));
    let result = ok_client.domain().get_tld_detail(params).await.unwrap();
    let raw_req = handle.join().unwrap();
    assert!(raw_req.starts_with("GET /v1/tlds/co.uk HTTP/1.1"));
    assert_eq!(result["tld"], json!("co.uk"));
}

#[tokio::test]
async fn blocks_cross_origin_redirect_to_protect_credentials() {
    let target_hit = Arc::new(AtomicBool::new(false));
    let target_hit_clone = Arc::clone(&target_hit);

    let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    target_listener.set_nonblocking(true).unwrap();

    let target_thread = thread::spawn(move || {
        for _ in 0..50 {
            if let Ok((mut stream, _)) = target_listener.accept() {
                target_hit_clone.store(true, Ordering::SeqCst);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                );
                break;
            }
            thread::sleep(std::time::Duration::from_millis(5));
        }
    });

    let redirect_resp = format!(
        "HTTP/1.1 302 Found\r\nLocation: http://{}/v1/pricing\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        target_addr
    );
    let (redirect_base_url, redirect_handle) = spawn_one_shot_server(redirect_resp);

    let client =
        DomScanClient::with_base_url(Some("dsk_super_secret".into()), redirect_base_url).unwrap();
    let err = client
        .meta()
        .get_pricing_info(Params::new())
        .await
        .expect_err("cross-origin redirect must be blocked");
    assert_eq!(err.status, 0);

    let _ = redirect_handle.join();
    let _ = target_thread.join();
    assert!(
        !target_hit.load(Ordering::SeqCst),
        "target origin must never receive credentials via redirect"
    );
}

#[tokio::test]
async fn rejects_non_http_base_url() {
    assert!(DomScanClient::with_base_url(None, "file:///etc/passwd").is_err());
    assert!(DomScanClient::with_base_url(None, "ftp://example.com").is_err());
}

#[tokio::test]
async fn skips_blank_api_key_and_null_array_items_and_parses_problem_json() {
    // 1. Blank API key omits Authorization/X-API-Key, null array items skipped, plain text "123" stays String
    let plain_resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 3\r\nConnection: close\r\n\r\n123".to_string();
    let (base_url, handle) = spawn_one_shot_server(plain_resp);
    let client = DomScanClient::with_base_url(Some("   ".into()), base_url).unwrap();

    let mut params = Params::new();
    params.insert("name".into(), json!("launch"));
    params.insert("tlds".into(), json!(["com", null, "io"]));
    let val = client
        .availability()
        .check_domain_availability(params)
        .await
        .unwrap();
    let raw_req = handle.join().unwrap();

    assert_eq!(val, Value::String("123".into()));
    assert!(raw_req.contains("tlds=com%2Cio"), "got request: {raw_req}");
    assert!(!raw_req.to_ascii_lowercase().contains("authorization:"));
    assert!(!raw_req.to_ascii_lowercase().contains("x-api-key:"));

    // 2. application/problem+json structured error decoding
    let err_body = r#"{"error":{"code":"INSUFFICIENT_CREDITS","message":"Need more credits"}}"#;
    let err_resp = format!(
        "HTTP/1.1 402 Payment Required\r\nContent-Type: application/problem+json; charset=utf-8\r\nX-Request-Id: req_rs_402\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        err_body.len(),
        err_body
    );
    let (err_url, err_handle) = spawn_one_shot_server(err_resp);
    let err_client = DomScanClient::with_base_url(Some("dsk_test".into()), err_url).unwrap();
    let mut domain_params = Params::new();
    domain_params.insert("domain".into(), json!("example.com"));
    let api_err = err_client
        .domain()
        .get_domain_value(domain_params)
        .await
        .expect_err("expected 402 error");
    let _ = err_handle.join();

    assert_eq!(api_err.status, 402);
    assert_eq!(api_err.code.as_deref(), Some("INSUFFICIENT_CREDITS"));
    assert_eq!(api_err.message, "Need more credits");
    assert_eq!(api_err.request_id.as_deref(), Some("req_rs_402"));
}
