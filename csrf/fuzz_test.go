package csrf

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// FuzzParseForm: dowolna treść i dowolny typ treści nie powodują paniki; wynik jest nil albo ma jeden z kodów
// tokenu lub formularza; treść większa niż limit przy typie formularza nigdy nie przechodzi; nil oznacza, że
// formularz niesie dokładnie token sesji.
// REQ: SAFE-005 CSRF-003
func FuzzParseForm(f *testing.F) {
	for _, seed := range [][2]string{
		{form, "csrf_token=" + sessionToken}, {form, "a=b&csrf_token=" + sessionToken + "&c=d"}, {form, "csrf_token=x"},
		{form, "csrf_token=%zz"}, {form, ""}, {form + "; charset=utf-8", "csrf_token=" + sessionToken},
		{"multipart/form-data; boundary=b", "--b--"}, {"application/json", `{"csrf_token":"x"}`}, {"", "csrf_token=" + sessionToken},
		{form, "csrf_token=" + sessionToken + "&csrf_token=other"}, {form, strings.Repeat("a=b&", 200)}, {"APPLICATION/X-WWW-FORM-URLENCODED", ";;;&&&==="},
	} {
		f.Add(seed[0], seed[1])
	}
	p := mustNew(f, Config{MaxFormBytes: 512})
	f.Fuzz(func(t *testing.T, contentType, body string) {
		r := httptest.NewRequest("POST", "https://app.example.org/x", strings.NewReader(body))
		r.Header.Set("Content-Type", contentType)
		err := p.Check(r, sessionToken)
		switch codeOf(err) {
		case "":
			if err != nil {
				t.Fatalf("an error without a code: %v", err)
			}
			if r.PostForm.Get(DefaultFieldName) != sessionToken {
				t.Fatalf("accepted without the token of the session: %q", body)
			}
			if len(body) > 512 {
				t.Fatalf("accepted a body of %d bytes", len(body))
			}
		case CodeTokenMissing, CodeTokenMismatch, CodeFormInvalid:
		default:
			t.Fatalf("unexpected code: %v", err)
		}
	})
}
