package domscan

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRejectsPathTraversalAndEmptyPathParams(t *testing.T) {
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tld":"co.uk"}`))
	}))
	defer server.Close()

	client := NewClient(&Config{
		APIKey:  "dsk_test",
		BaseURL: server.URL,
	})

	for _, malicious := range []string{"", ".", "..", "../credits", `com\credits`, "com\r\nX-Injected: 1"} {
		_, err := client.Domain.GetTldDetail(context.Background(), Params{"tld": malicious})
		if err == nil {
			t.Fatalf("expected error for malicious path param %q, got nil", malicious)
		}
	}
	if called {
		t.Fatal("expected HTTP server not to be called for invalid path parameters")
	}

	result, err := client.Domain.GetTldDetail(context.Background(), Params{"tld": "co.uk"})
	if err != nil {
		t.Fatalf("expected valid dotted tld to succeed, got error: %v", err)
	}
	if !called || result == nil {
		t.Fatal("expected server to be called for valid tld")
	}
}

func TestStripsCredentialsOnCrossOriginRedirect(t *testing.T) {
	var receivedAuth string
	var receivedAPIKey string

	targetServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = r.Header.Get("Authorization")
		receivedAPIKey = r.Header.Get("X-API-Key")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer targetServer.Close()

	redirectServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetServer.URL+"/v1/pricing", http.StatusFound)
	}))
	defer redirectServer.Close()

	client := NewClient(&Config{
		APIKey:  "dsk_super_secret",
		BaseURL: redirectServer.URL,
	})

	_, err := client.Meta.GetPricingInfo(context.Background(), nil)
	if err != nil {
		t.Fatalf("unexpected error following redirect: %v", err)
	}
	if receivedAuth != "" {
		t.Fatalf("expected Authorization header stripped on cross-origin redirect, got %q", receivedAuth)
	}
	if receivedAPIKey != "" {
		t.Fatalf("expected X-API-Key header stripped on cross-origin redirect, got %q", receivedAPIKey)
	}
}

func TestSerializesTimeAsRFC3339AndSkipsNilSliceElements(t *testing.T) {
	var rawQuery string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	client := NewClient(&Config{
		APIKey:  "dsk_test",
		BaseURL: server.URL,
	})

	ts := time.Date(2026, 8, 1, 12, 30, 0, 0, time.UTC)
	_, err := client.Dns.GetDnsHistory(context.Background(), Params{
		"domain": "example.com",
		"from":   ts,
		"tlds":   []any{"com", nil, "io"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !strings.Contains(rawQuery, "from=2026-08-01T12%3A30%3A00Z") {
		t.Fatalf("expected RFC3339 timestamp in query, got %q", rawQuery)
	}
	if !strings.Contains(rawQuery, "tlds=com%2Cio") {
		t.Fatalf("expected nil slice elements to be skipped, got %q", rawQuery)
	}
}

func TestParsesProblemJsonStructuredError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
		w.Header().Set("X-Request-Id", "req_go_402")
		w.WriteHeader(http.StatusPaymentRequired)
		_, _ = w.Write([]byte(`{"error":{"code":"INSUFFICIENT_CREDITS","message":"Need more credits"}}`))
	}))
	defer server.Close()

	client := NewClient(&Config{
		APIKey:  "dsk_test",
		BaseURL: server.URL,
	})

	_, err := client.Domain.GetDomainValue(context.Background(), Params{"domain": "example.com"})
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *APIError, got %T (%v)", err, err)
	}
	if apiErr.Status != 402 || apiErr.Code != "INSUFFICIENT_CREDITS" || apiErr.Message != "Need more credits" || apiErr.RequestID != "req_go_402" {
		t.Fatalf("unexpected APIError fields: %+v", apiErr)
	}
}

func TestClonesConfigHeadersAndRejectsNonHTTPBaseURL(t *testing.T) {
	var seenHeader string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHeader = r.Header.Get("X-Custom")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	inputHeaders := map[string]string{"X-Custom": "original"}
	client := NewClient(&Config{
		APIKey:  "dsk_test",
		BaseURL: server.URL,
		Headers: inputHeaders,
	})
	inputHeaders["X-Custom"] = "mutated"

	_, err := client.Meta.GetPricingInfo(context.Background(), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if seenHeader != "original" {
		t.Fatalf("expected cloned header value 'original', got %q", seenHeader)
	}

	badClient := NewClient(&Config{BaseURL: "file:///etc/passwd"})
	if _, err := badClient.Meta.GetPricingInfo(context.Background(), nil); err == nil {
		t.Fatal("expected error for non-http BaseURL")
	}
}
