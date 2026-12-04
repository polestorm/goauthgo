package session

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// FuzzParseCookie: dowolny nagłówek Cookie nie powoduje paniki i nie daje sesji; do magazynu dociera tylko
// wartość, którą Start mógł wystawić (43 znaki alfabetu Base64 URL w postaci kanonicznej).
// REQ: SAFE-005 SES-001
func FuzzParseCookie(f *testing.F) {
	for _, seed := range []string{
		"", "__Host-session=", "__Host-session=" + strings.Repeat("A", 43), "__Host-session=" + strings.Repeat("A", 42) + "B",
		"a=b; __Host-session=" + strings.Repeat("_", 43) + "; c=d", "__Host-session=\"" + strings.Repeat("-", 43) + "\"",
		"__Host-session=" + strings.Repeat("A", 20) + "\n" + strings.Repeat("A", 22), "__Host-session=x; __Host-session=" + strings.Repeat("A", 43),
		"__host-session=" + strings.Repeat("A", 43), "=;;=", "__Host-session=" + strings.Repeat("A", 5000),
	} {
		f.Add(seed)
	}
	fx := setup(f, Config{})
	f.Fuzz(func(t *testing.T, header string) {
		r := httptest.NewRequest("GET", "https://app.example.org/", nil)
		r.Header.Set("Cookie", header)
		before := fx.store.reads.Load()
		s, err := fx.m.Load(ctx, r)
		if s != nil || codeOf(err) != CodeNone {
			t.Fatalf("a session or an unexpected error: %+v, %v", s, err)
		}
		reached := fx.store.reads.Load() != before
		value, canonical := "", false
		if c, err := r.Cookie(DefaultCookieName); err == nil {
			value = c.Value
			if len(value) == tokenLength && strings.Trim(value, tokenAlphabet) == "" {
				raw, err := tokenEncoding.DecodeString(value)
				canonical = err == nil && tokenEncoding.EncodeToString(raw) == value
			}
		}
		if reached != canonical {
			t.Fatalf("value %q: reached the store %v, canonical %v", value, reached, canonical)
		}
	})
}
