package flow

import (
	"encoding/base64"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/polestorm/goauthgo/throttle"
	"github.com/polestorm/goauthgo/totp"
)

// dump zbiera wszystkie napisy i ciągi bajtów osiągalne z wartości, także z pól nieeksportowanych.
func dump(v reflect.Value, out *[]string, seen map[uintptr]bool) {
	switch v.Kind() {
	case reflect.String:
		*out = append(*out, v.String())
	case reflect.Pointer:
		if v.IsNil() || seen[v.Pointer()] {
			return
		}
		seen[v.Pointer()] = true
		dump(v.Elem(), out, seen)
	case reflect.Interface:
		if !v.IsNil() {
			dump(v.Elem(), out, seen)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			dump(v.Field(i), out, seen)
		}
	case reflect.Map:
		for it := v.MapRange(); it.Next(); {
			dump(it.Key(), out, seen)
			dump(it.Value(), out, seen)
		}
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			b := make([]byte, v.Len())
			for i := range b {
				b[i] = byte(v.Index(i).Uint())
			}
			*out = append(*out, string(b))
			return
		}
		for i := range v.Len() {
			dump(v.Index(i), out, seen)
		}
	}
}

// secrets to sekrety użyte w scenariuszu, każdy w postaci tekstowej i, jeśli to Base64 URL, także surowej.
type secrets map[string]string

func (s secrets) add(name, value string) {
	if value == "" {
		return
	}
	s[name] = value
	if raw, err := base64.RawURLEncoding.DecodeString(value); err == nil && len(raw) >= 16 {
		s[name+" (raw)"] = string(raw)
	}
}

func (s secrets) search(t *testing.T, where, text string) {
	t.Helper()
	for name, v := range s {
		if strings.Contains(text, v) {
			t.Errorf("%s contains %s", where, name)
		}
	}
}

// scenario przechodzi przez wszystkie operacje, które dotykają sekretów, udane i nieudane, i zwraca użyte
// sekrety oraz wszystkie błędy, jakie biblioteka zwróciła.
func scenario(t *testing.T, x *full) (secrets, []error) {
	t.Helper()
	sec, errs := secrets{}, []error(nil)
	note := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	const wrong, next, afterReset = "zupelnie inne haslo 2026 q", "nowe haslo wlasciciela 2026 w", "haslo po resecie konta 2026 e"
	sec.add("the password", goodPassword)
	sec.add("a wrong password", wrong)
	sec.add("the new password", next)
	sec.add("the password after the reset", afterReset)

	_, err, _ := x.loginFrom("192.0.2.7:51234", goodLogin, wrong)
	note(err)
	secret, backup := x.enable()
	sec.add("the TOTP secret", string(secret))
	sec.add("the TOTP secret in Base32", totp.EncodeSecret(secret))
	for i, c := range backup {
		sec.add(fmt.Sprintf("backup code %d", i), c)
	}
	_, _, err = x.signIn("")
	note(err)
	code := x.code(secret, 0)
	sec.add("a one-time code", code)
	s, cookie, err := x.signIn(code)
	if err != nil {
		t.Fatal(err)
	}
	sec.add("a session token", cookie.Value)
	sec.add("a CSRF token", s.CSRFToken)
	_, _, err = x.signIn(code) // powtórzony kod
	note(err)
	_, c2, err := x.signIn(backup[0])
	if err != nil {
		t.Fatal(err)
	}
	sec.add("a second session token", c2.Value)
	_, _, err = x.signIn(backup[0]) // zużyty kod zapasowy
	note(err)

	x.now = x.now.Add(30 * time.Second)
	_, err = x.f.ConfirmIdentity(ctx, s, Credentials{Password: wrong, Code: x.code(secret, 0)}, AllComponents)
	note(err)
	sec.add("a second one-time code", x.code(secret, 0))
	if _, err = x.f.ConfirmIdentity(ctx, s, Credentials{Password: goodPassword, Code: x.code(secret, 0)}, AllComponents); err != nil {
		t.Fatal(err)
	}
	x.now = x.now.Add(30 * time.Second)
	s, cookie, err = x.reauth(cookie, goodPassword, x.code(secret, 0))
	if err != nil {
		t.Fatal(err)
	}
	sec.add("a renewed session token", cookie.Value)
	note(x.f.ChangePassword(ctx, s, wrong, next))
	note(x.f.ChangePassword(ctx, s, goodPassword, "krotkie"))
	sec.add("a rejected new password", "krotkie")
	if err := x.f.ChangePassword(ctx, s, goodPassword, next); err != nil {
		t.Fatal(err)
	}

	if err := x.f.RequestReset(ctx, post("/reset"), goodLogin); err != nil {
		t.Fatal(err)
	}
	m, err := x.f.IssueReset(ctx, "admin-1", "account-1")
	if err != nil {
		t.Fatal(err)
	}
	for i, sent := range append(x.sent, m) {
		sec.add(fmt.Sprintf("reset token %d", i), sent.Token)
	}
	x.now = x.now.Add(30 * time.Second)
	note(x.f.ResetPassword(ctx, post("/reset"), m.Token+"x", afterReset, x.code(secret, 0)))
	note(x.f.ResetPassword(ctx, post("/reset"), m.Token, afterReset, "000000"))
	if err := x.f.ResetPassword(ctx, post("/reset"), m.Token, afterReset, x.code(secret, 0)); err != nil {
		t.Fatal(err)
	}
	note(x.f.ResetPassword(ctx, post("/reset"), m.Token, afterReset, x.code(secret, 0))) // token zużyty
	if len(errs) < 8 {
		t.Fatalf("the scenario produced only %d refusals", len(errs))
	}
	return sec, errs
}

// K6: hasła, kody, tokeny i sekrety TOTP nie trafiają do błędów ani do zdarzeń, a typy niosące sekret nie
// wypisują go przez pakiet fmt.
// REQ: SAFE-002
func TestSecretsNeverLeak(t *testing.T) {
	x := setupFull(t, throttle.Config{})
	sec, errs := scenario(t, x)
	for _, err := range errs {
		for e := err; e != nil; e = errors.Unwrap(e) {
			sec.search(t, fmt.Sprintf("the error %q", codeOf(err)), fmt.Sprintf("%v %+v %#v", e, e, e))
		}
	}
	if len(x.events) < 15 {
		t.Fatalf("only %d events", len(x.events))
	}
	for _, e := range x.events {
		sec.search(t, "the event "+string(e.Code), fmt.Sprintf("%+v", e))
	}
	token := x.sent[0].Token
	e := Enrollment{URI: "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ", Secret: "GEZDGNBVGY3TQOJQ"}
	for _, v := range []any{
		Credentials{Login: goodLogin, Password: goodPassword, Code: "123456"}, &Credentials{Password: goodPassword},
		e, &e, x.sent[0], &x.sent[0], []any{Credentials{Password: goodPassword}},
		struct{ C Credentials }{Credentials{Password: goodPassword}},
	} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			out := fmt.Sprintf(format, v)
			if strings.Contains(out, goodPassword) || strings.Contains(out, "GEZDGNBV") || strings.Contains(out, token) || strings.Contains(out, "123456") {
				t.Errorf("%T printed with %s shows a secret: %s", v, format, out)
			}
		}
	}
}

// Magazyn dostaje wyłącznie skróty tokenów sesji i resetu oraz kodów zapasowych; nie ma w nim też haseł ani
// kodów jednorazowych. Test czyta cały stan magazynu po scenariuszu.
// REQ: SAFE-004
func TestStoreHoldsNoSecrets(t *testing.T) {
	x := setupFull(t, throttle.Config{})
	sec, _ := scenario(t, x)
	// sekret generatora magazyn przechowuje z założenia (aplikacja może go szyfrować przez Seal i Open)
	delete(sec, "the TOTP secret")
	delete(sec, "the TOTP secret in Base32")
	var all []string
	dump(reflect.ValueOf(x.mem), &all, map[uintptr]bool{})
	if len(all) < 20 {
		t.Fatalf("the dump of the store has only %d values", len(all))
	}
	sec.search(t, "the store", strings.Join(all, "\x00"))
	// kontrola samego testu: skrót hasła w magazynie jest, więc zrzut naprawdę sięga do danych kont
	if !strings.Contains(strings.Join(all, "\x00"), "$argon2id$") {
		t.Error("the dump does not reach the accounts")
	}
}
