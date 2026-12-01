package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func request(t *testing.T, h http.Handler, method, path string, header map[string]string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(method, "https://demo.example"+path, nil)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Result()
}

// TestSkeletonPages: strona główna i kontrola stanu odpowiadają, strony kolejnych etapów mówią 501, a każda
// odpowiedź ma nagłówki bezpieczeństwa.
func TestSkeletonPages(t *testing.T) {
	h := newHandler()
	for _, c := range []struct {
		method, path string
		status       int
		body         string
	}{
		{"GET", "/", http.StatusOK, "goauthgo demo"},
		{"GET", "/healthz", http.StatusOK, "ok"},
		{"GET", "/login", http.StatusNotImplemented, "not implemented"},
		{"POST", "/login", http.StatusNotImplemented, "not implemented"},
		{"GET", "/missing", http.StatusNotFound, ""},
	} {
		resp := request(t, h, c.method, c.path, nil)
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != c.status || !strings.Contains(string(body), c.body) {
			t.Errorf("%s %s: status %d, body %q; want %d with %q", c.method, c.path, resp.StatusCode, body, c.status, c.body)
		}
		for _, name := range []string{"Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy", "Cache-Control"} {
			if resp.Header.Get(name) == "" {
				t.Errorf("%s %s: no %s header", c.method, c.path, name)
			}
		}
	}
}

// TestCrossSitePostRefused: żądanie zmieniające stan z innej witryny jest odrzucane kodem 403, zanim dotrze do
// trasy; to samo żądanie z tej samej witryny i żądanie bez nagłówków przeglądarki docierają do trasy.
func TestCrossSitePostRefused(t *testing.T) {
	h := newHandler()
	for _, c := range []struct {
		name   string
		header map[string]string
		status int
	}{
		{"cross-site fetch metadata", map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
		{"foreign origin", map[string]string{"Origin": "https://attacker.example"}, http.StatusForbidden},
		{"same origin", map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "https://demo.example"}, http.StatusNotImplemented},
		{"htmx same origin", map[string]string{"Sec-Fetch-Site": "same-origin", "HX-Request": "true"}, http.StatusNotImplemented},
		{"no browser headers", nil, http.StatusNotImplemented},
	} {
		if resp := request(t, h, "POST", "/login", c.header); resp.StatusCode != c.status {
			t.Errorf("%s: status %d, want %d", c.name, resp.StatusCode, c.status)
		}
	}
	if resp := request(t, h, "GET", "/", map[string]string{"Sec-Fetch-Site": "cross-site"}); resp.StatusCode != http.StatusOK {
		t.Errorf("cross-site GET: status %d, want 200", resp.StatusCode)
	}
}
