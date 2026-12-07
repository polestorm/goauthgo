package csrf

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const sessionToken = "kq3ZcVb1mJt0w8yXh2uN5rGfLpDaSe7iOoTzQxWvYcA" // wartość testowa o kształcie tokenu

func codeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func mustNew(t testing.TB, c Config) *Protection {
	t.Helper()
	p, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// req buduje żądanie do https://app.example.org; headers to pary nazwa, wartość.
func req(method, body string, headers ...string) *http.Request {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, "https://app.example.org/account/password", rd)
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	return r
}

const form = "application/x-www-form-urlencoded"

// Żądanie zmieniające stan z innej witryny jest odrzucane na podstawie Sec-Fetch-Site i Origin, także gdy niesie
// poprawny token; żądania metodami bezpiecznymi przechodzą (ASVS V3.5.1, V3.5.3).
// REQ: CSRF-001
func TestCrossOrigin(t *testing.T) {
	p := mustNew(t, Config{})
	good := "csrf_token=" + sessionToken
	for _, c := range []struct {
		name    string
		r       *http.Request
		session string
		want    Code
	}{
		{"cross-site POST", req("POST", good, "Content-Type", form, "Sec-Fetch-Site", "cross-site"), sessionToken, CodeCrossOrigin},
		{"same-site POST from a sibling host", req("POST", good, "Content-Type", form, "Sec-Fetch-Site", "same-site"), sessionToken, CodeCrossOrigin},
		{"cross-site POST without a session", req("POST", "", "Sec-Fetch-Site", "cross-site"), "", CodeCrossOrigin},
		{"POST with a foreign Origin", req("POST", good, "Content-Type", form, "Origin", "https://evil.example.net"), sessionToken, CodeCrossOrigin},
		{"PUT, PATCH and DELETE are not safe", req("DELETE", "", "Sec-Fetch-Site", "cross-site"), "", CodeCrossOrigin},
		{"cross-site PUT", req("PUT", "", "Origin", "https://evil.example.net"), "", CodeCrossOrigin},
		{"cross-site PATCH", req("PATCH", "", "Sec-Fetch-Site", "cross-site"), "", CodeCrossOrigin},
		{"same-origin POST", req("POST", good, "Content-Type", form, "Sec-Fetch-Site", "same-origin", "Origin", "https://app.example.org"), sessionToken, ""},
		{"POST typed into the address bar or from a bookmark", req("POST", good, "Content-Type", form, "Sec-Fetch-Site", "none"), sessionToken, ""},
		{"POST with the Origin of the site", req("POST", good, "Content-Type", form, "Origin", "https://app.example.org"), sessionToken, ""},
		{"cross-site GET", req("GET", "", "Sec-Fetch-Site", "cross-site"), sessionToken, ""},
		{"cross-site HEAD", req("HEAD", "", "Sec-Fetch-Site", "cross-site"), sessionToken, ""},
		{"cross-site OPTIONS", req("OPTIONS", "", "Sec-Fetch-Site", "cross-site"), sessionToken, ""},
	} {
		if got := codeOf(p.Check(c.r, c.session)); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	// zaufane pochodzenie przechodzi kontrolę pochodzenia, ale w sesji nadal potrzebuje tokenu
	trusted := mustNew(t, Config{TrustedOrigins: []string{"https://sso.example.org"}})
	from := []string{"Origin", "https://sso.example.org", "Sec-Fetch-Site", "cross-site"}
	if err := trusted.Check(req("POST", "", from...), ""); err != nil {
		t.Errorf("a trusted origin without a session: %v", err)
	}
	if got := codeOf(trusted.Check(req("POST", "", from...), sessionToken)); got != CodeTokenMissing {
		t.Errorf("a trusted origin within a session without the token: %q", got)
	}
	if got := codeOf(trusted.Check(req("POST", "", "Origin", "https://evil.example.net", "Sec-Fetch-Site", "cross-site"), "")); got != CodeCrossOrigin {
		t.Errorf("another origin with a trusted one configured: %q", got)
	}
}

// Token związany z sesją jest wymagany w każdym żądaniu zmieniającym stan w ramach sesji; przyjmowany z pola
// formularza albo z nagłówka (HTMX); można go wyłączyć (NIST pkt 5.1, ADR 0003 pkt 2).
// REQ: CSRF-003
func TestToken(t *testing.T) {
	p := mustNew(t, Config{})
	other := strings.Repeat("B", 43)
	for _, c := range []struct {
		name string
		r    *http.Request
		want Code
	}{
		{"the token in the form field", req("POST", "name=x&csrf_token="+sessionToken, "Content-Type", form), ""},
		{"the form with a charset parameter", req("POST", "csrf_token="+sessionToken, "Content-Type", form+"; charset=UTF-8"), ""},
		{"the token in the header field", req("POST", "", "X-CSRF-Token", sessionToken), ""},
		{"the header field on a JSON request", req("PUT", `{"a":1}`, "Content-Type", "application/json", "X-CSRF-Token", sessionToken), ""},
		{"the header field on a multipart request", req("POST", "--b--", "Content-Type", "multipart/form-data; boundary=b", "X-CSRF-Token", sessionToken), ""},
		{"DELETE with the header field", req("DELETE", "", "X-CSRF-Token", sessionToken), ""},
		{"no token", req("POST", "name=x", "Content-Type", form), CodeTokenMissing},
		{"no body", req("POST", ""), CodeTokenMissing},
		{"an empty token", req("POST", "csrf_token=", "Content-Type", form), CodeTokenMissing},
		{"DELETE without a token", req("DELETE", ""), CodeTokenMissing},
		{"the token of another session in the form", req("POST", "csrf_token="+other, "Content-Type", form), CodeTokenMismatch},
		{"the token of another session in the header", req("POST", "", "X-CSRF-Token", other), CodeTokenMismatch},
		{"a prefix of the token", req("POST", "", "X-CSRF-Token", sessionToken[:42]), CodeTokenMismatch},
		{"the token with a suffix", req("POST", "", "X-CSRF-Token", sessionToken+"A"), CodeTokenMismatch},
		{"the token in another letter case", req("POST", "", "X-CSRF-Token", strings.ToLower(sessionToken)), CodeTokenMismatch},
		{"a wrong header wins over a right form field", req("POST", "csrf_token="+sessionToken, "Content-Type", form, "X-CSRF-Token", other), CodeTokenMismatch},
		{"the token in a multipart body only", req("POST", "--b\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\n"+sessionToken+"\r\n--b--\r\n", "Content-Type", "multipart/form-data; boundary=b"), CodeTokenMissing},
		{"the token in a JSON body only", req("POST", `{"csrf_token":"`+sessionToken+`"}`, "Content-Type", "application/json"), CodeTokenMissing},
		{"a malformed form", req("POST", "csrf_token=%zz", "Content-Type", form), CodeFormInvalid},
	} {
		if got := codeOf(p.Check(c.r, sessionToken)); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	// token w adresie nie jest czytany (trafiłby do dzienników serwera i nagłówka Referer)
	r := httptest.NewRequest("POST", "https://app.example.org/x?csrf_token="+sessionToken, strings.NewReader("a=b"))
	r.Header.Set("Content-Type", form)
	if got := codeOf(p.Check(r, sessionToken)); got != CodeTokenMissing {
		t.Errorf("the token in the query string: %q", got)
	}
	// metody bezpieczne i żądania bez sesji nie potrzebują tokenu
	for _, m := range []string{"GET", "HEAD", "OPTIONS"} {
		if err := p.Check(req(m, ""), sessionToken); err != nil {
			t.Errorf("%s without a token: %v", m, err)
		}
	}
	if err := p.Check(req("POST", "login=x", "Content-Type", form), ""); err != nil {
		t.Errorf("POST without a session: %v", err)
	}
	// po sprawdzeniu handler nadal czyta formularz
	r = req("POST", "name=Jan+Kowalski&csrf_token="+sessionToken, "Content-Type", form)
	if err := p.Check(r, sessionToken); err != nil {
		t.Fatal(err)
	}
	if got := r.PostFormValue("name"); got != "Jan Kowalski" {
		t.Errorf("the handler reads %q from the form", got)
	}
	// własne nazwy pola i nagłówka
	custom := mustNew(t, Config{FieldName: "_csrf", HeaderName: "X-XSRF-Token"})
	if custom.FieldName() != "_csrf" || custom.HeaderName() != "X-XSRF-Token" || p.FieldName() != DefaultFieldName || p.HeaderName() != DefaultHeaderName {
		t.Error("the names of the field and the header")
	}
	if err := custom.Check(req("POST", "_csrf="+sessionToken, "Content-Type", form), sessionToken); err != nil {
		t.Errorf("a custom field name: %v", err)
	}
	if err := custom.Check(req("POST", "", "X-XSRF-Token", sessionToken), sessionToken); err != nil {
		t.Errorf("a custom header name: %v", err)
	}
	if got := codeOf(custom.Check(req("POST", "csrf_token="+sessionToken, "Content-Type", form, "X-CSRF-Token", sessionToken), sessionToken)); got != CodeTokenMissing {
		t.Errorf("the default names with custom ones configured: %q", got)
	}
	// wyłączony token: zostaje kontrola pochodzenia
	off := mustNew(t, Config{NoToken: true})
	if err := off.Check(req("POST", ""), sessionToken); err != nil {
		t.Errorf("NoToken: %v", err)
	}
	if got := codeOf(off.Check(req("POST", "", "Sec-Fetch-Site", "cross-site"), sessionToken)); got != CodeCrossOrigin {
		t.Errorf("NoToken, cross-site: %q", got)
	}
}

// Formularz większy niż limit daje błąd ze stałym kodem, a nie czytanie bez końca.
// REQ: SAFE-005
func TestFormLimit(t *testing.T) {
	p := mustNew(t, Config{MaxFormBytes: 256})
	fits := "csrf_token=" + sessionToken + "&pad=" + strings.Repeat("x", 256-len("csrf_token=&pad=")-len(sessionToken))
	if len(fits) != 256 {
		t.Fatal(len(fits))
	}
	if err := p.Check(req("POST", fits, "Content-Type", form), sessionToken); err != nil {
		t.Errorf("a form of exactly the limit: %v", err)
	}
	if got := codeOf(p.Check(req("POST", fits+"x", "Content-Type", form), sessionToken)); got != CodeFormInvalid {
		t.Errorf("a form over the limit: %q", got)
	}
	// nagłówek zwalnia z czytania treści, także za dużej
	if err := p.Check(req("POST", strings.Repeat("x", 4096), "Content-Type", form, "X-CSRF-Token", sessionToken), sessionToken); err != nil {
		t.Errorf("a large form with the header field: %v", err)
	}
	big := mustNew(t, Config{})
	body := url.Values{"csrf_token": {sessionToken}, "text": {strings.Repeat("ż", 400_000)}}.Encode()
	if err := big.Check(req("POST", body, "Content-Type", form), sessionToken); len(body) > DefaultMaxFormBytes && err == nil || len(body) <= DefaultMaxFormBytes && err != nil {
		t.Errorf("a form of %d bytes with the default limit: %v", len(body), err)
	}
}

func TestConfig(t *testing.T) {
	for name, c := range map[string]Config{
		"an origin without a scheme":  {TrustedOrigins: []string{"sso.example.org"}},
		"an origin with a path":       {TrustedOrigins: []string{"https://sso.example.org/login"}},
		"a negative limit":            {MaxFormBytes: -1},
		"a header name with a space":  {HeaderName: "X CSRF"},
		"a header name with a colon":  {HeaderName: "X-CSRF:"},
		"a field name with an equals": {FieldName: "a=b"},
	} {
		if _, err := New(c); codeOf(err) != CodeInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	err := mustNew(t, Config{}).Check(req("POST", "", "X-CSRF-Token", "wrong-token-value"), sessionToken)
	if err == nil || strings.Contains(err.Error(), sessionToken) || strings.Contains(err.Error(), "wrong-token-value") {
		t.Errorf("the error repeats a token: %v", err)
	}
	if got := err.Error(); got != "csrf: the CSRF token is not the token of the session [csrf-token-mismatch]" {
		t.Errorf("error text: %q", got)
	}
}

func Example() {
	protection, err := New(Config{})
	if err != nil {
		fmt.Println(err)
		return
	}
	// The session of the request gives the expected token: session.Session.CSRFToken.
	expected := "kq3ZcVb1mJt0w8yXh2uN5rGfLpDaSe7iOoTzQxWvYcA"

	post := httptest.NewRequest("POST", "https://app.example.org/account/password", strings.NewReader("csrf_token="+expected))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	fmt.Println(protection.Check(post, expected))

	forged := httptest.NewRequest("POST", "https://app.example.org/account/password", nil)
	forged.Header.Set("Sec-Fetch-Site", "cross-site")
	fmt.Println(protection.Check(forged, expected))
	// Output:
	// <nil>
	// csrf: a request that changes state came from another origin [csrf-cross-origin]
}
