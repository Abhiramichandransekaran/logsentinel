package api

import (
	"net/http/httptest"
	"testing"
)

func TestRemoteIPBehindProxy(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "[::1]:5555"
	r.Header.Set("CF-Connecting-IP", "203.0.113.9")
	r.Header.Set("X-Forwarded-For", "198.51.100.1, 10.0.0.1")

	trustProxy = false
	if got := remoteIP(r); got != "::1" {
		t.Fatalf("untrusted: proxy headers must be ignored, got %s", got)
	}
	trustProxy = true
	defer func() { trustProxy = false }()
	if got := remoteIP(r); got != "203.0.113.9" {
		t.Fatalf("trusted: want Cloudflare client IP, got %s", got)
	}
	r.Header.Del("CF-Connecting-IP")
	if got := remoteIP(r); got != "198.51.100.1" {
		t.Fatalf("trusted: want first X-Forwarded-For entry, got %s", got)
	}
	r.Header.Set("CF-Connecting-IP", "not-an-ip")
	r.Header.Del("X-Forwarded-For")
	if got := remoteIP(r); got != "::1" {
		t.Fatalf("garbage header must fall back to the socket address, got %s", got)
	}
}
