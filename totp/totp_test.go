package totp

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/polestorm/goauthgo/internal/testkit"
)

// seed zwraca ziarno o długości n: znaki „1234567890” powtarzane, jak w dodatkach RFC 4226 i RFC 6238.
func seed(n int) []byte {
	return []byte(strings.Repeat("1234567890", 7)[:n])
}

// Wartości testowe HOTP z RFC 4226, dodatek D, wycięte z pobranego tekstu: dziesięć liczników.
// REQ: MFA-001
func TestVectorsHOTP(t *testing.T) {
	text := testkit.RFCText(t, "rfc4226.txt")
	if !strings.Contains(text, "0x3132333435363738393031323334353637383930") {
		t.Fatal("the secret of appendix D is not in the fetched text")
	}
	rows := regexp.MustCompile(`(?m)^   (\d)        +[0-9a-f]{7,8} +\d+ +(\d{6})\s*$`).FindAllStringSubmatch(text, -1)
	if len(rows) != 10 {
		t.Fatalf("%d rows of appendix D found, want 10", len(rows))
	}
	for _, r := range rows {
		count, _ := strconv.Atoi(r[1])
		if got := HOTP(seed(20), uint64(count), Params{}); got != r[2] {
			t.Errorf("count %d: %s, want %s", count, got, r[2])
		}
	}
}

// Wektory TOTP z RFC 6238, dodatek B, wycięte z pobranego tekstu: sześć chwil, trzy algorytmy, 8 cyfr.
// REQ: MFA-001
func TestVectorsTOTP(t *testing.T) {
	text := testkit.RFCText(t, "rfc6238.txt")
	// ziarna z kodu dodatku A: 20, 32 i 64 bajty tych samych znaków
	for _, n := range []int{20, 32, 64} {
		want := hex.EncodeToString(seed(n))
		if !strings.Contains(strings.NewReplacer("\" +\n         \"", "", "\n", "").Replace(text), want[:40]) {
			t.Fatalf("the %d-byte seed is not in the fetched text", n)
		}
	}
	rows := regexp.MustCompile(`(?m)^  \| +(\d+) +\| +\S+ +\| ([0-9A-F]{16}) \| (\d{8}) \| +(SHA\d+) +\|$`).FindAllStringSubmatch(text, -1)
	if len(rows) != 18 {
		t.Fatalf("%d rows of appendix B found, want 18", len(rows))
	}
	lengths := map[string]int{"SHA1": 20, "SHA256": 32, "SHA512": 64}
	for _, r := range rows {
		unix, _ := strconv.ParseInt(r[1], 10, 64)
		p := Params{Algorithm: Algorithm(r[4]), Digits: 8}
		at := time.Unix(unix, 0)
		if got := fmt.Sprintf("%016X", Step(at, p)); got != r[2] {
			t.Errorf("time %d: step %s, want %s", unix, got, r[2])
		}
		secret := seed(lengths[r[4]])
		if got := At(secret, at, p); got != r[3] {
			t.Errorf("time %d %s: %s, want %s", unix, r[4], got, r[3])
		}
		if step, ok := Check(secret, r[3], at, p, 0); !ok || fmt.Sprintf("%016X", step) != r[2] {
			t.Errorf("time %d %s: Check refuses the vector", unix, r[4])
		}
	}
}

// Kod jest przyjmowany w oknie o podanej liczbie okresów w obie strony; poza oknem jest odrzucany; Check zwraca
// numer okresu, który pasował.
// REQ: MFA-003
func TestWindow(t *testing.T) {
	secret := NewSecret()
	base := time.Unix(1_800_000_000, 0) // początek okresu
	if base.Unix()%30 != 0 {
		t.Fatal("the base time is not at the start of a period")
	}
	code := At(secret, base, Params{})
	step := Step(base, Params{})
	for _, c := range []struct {
		offset time.Duration
		window int
		ok     bool
	}{
		{0, 0, true}, {29 * time.Second, 0, true}, {30 * time.Second, 0, false}, {-time.Second, 0, false},
		{30 * time.Second, 1, true}, {59 * time.Second, 1, true}, {60 * time.Second, 1, false},
		{-time.Second, 1, true}, {-30 * time.Second, 1, true}, {-31 * time.Second, 1, false},
		{89 * time.Second, 2, true}, {90 * time.Second, 2, false}, {-60 * time.Second, 2, true}, {-61 * time.Second, 2, false},
	} {
		got, ok := Check(secret, code, base.Add(c.offset), Params{}, c.window)
		if ok != c.ok || ok && got != step {
			t.Errorf("offset %v, window %d: step %d, ok %v; want ok %v", c.offset, c.window, got, ok, c.ok)
		}
	}
	for name, ok := range map[string]bool{
		"a window of 3":      func() bool { _, ok := Check(secret, code, base, Params{}, 3); return ok }(),
		"a negative window":  func() bool { _, ok := Check(secret, code, base, Params{}, -1); return ok }(),
		"a code of 5 digits": func() bool { _, ok := Check(secret, code[:5], base, Params{}, 1); return ok }(),
		"a code of 7 digits": func() bool { _, ok := Check(secret, code+"0", base, Params{}, 1); return ok }(),
		"an empty code":      func() bool { _, ok := Check(secret, "", base, Params{}, 1); return ok }(),
		"an empty secret":    func() bool { _, ok := Check(nil, At(nil, base, Params{}), base, Params{}, 1); return ok }(),
		"an 8-digit code for 6-digit parameters": func() bool {
			_, ok := Check(secret, At(secret, base, Params{Digits: 8}), base, Params{}, 1)
			return ok
		}(),
		"unusable parameters": func() bool { _, ok := Check(secret, code, base, Params{Digits: 7}, 1); return ok }(),
	} {
		if ok {
			t.Errorf("%s was accepted", name)
		}
	}
	// kod innego sekretu nie pasuje (poza zbiegiem okoliczności 3 na milion w oknie ±1)
	other := NewSecret()
	if _, ok := Check(other, code, base, Params{}, 1); ok && At(other, base, Params{}) != code {
		if a, b := At(other, base.Add(-30*time.Second), Params{}), At(other, base.Add(30*time.Second), Params{}); a != code && b != code {
			t.Error("a code of another secret was accepted")
		}
	}
}

// Sekret ma 160 bitów z crypto/rand; parametry domyślne to SHA-1, 6 cyfr i 30 s; kod ma zawsze pełną długość.
// REQ: MFA-002
func TestSecretAndParams(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		s := NewSecret()
		if len(s) != 20 || seen[string(s)] {
			t.Fatalf("secret %d: %d bytes, repeated %v", i, len(s), seen[string(s)])
		}
		seen[string(s)] = true
	}
	if p, ok := (Params{}).Normalized(); !ok || p != (Params{Algorithm: SHA1, Digits: 6, Period: 30}) {
		t.Errorf("defaults: %+v", p)
	}
	for _, p := range []Params{{Digits: 7}, {Digits: 10}, {Algorithm: "MD5"}, {Period: 14}, {Period: 121}, {Period: -30}, {Algorithm: "sha1"}} {
		if _, ok := p.Normalized(); ok || HOTP(seed(20), 1, p) != "" || At(seed(20), time.Unix(59, 0), p) != "" {
			t.Errorf("%+v is accepted", p)
		}
	}
	// wiodące zera zostają: licznik 3 dla ziarna testowego daje przy 8 cyfrach kod zaczynający się od zera? szukamy
	found := false
	for c := uint64(0); c < 200 && !found; c++ {
		code := HOTP(seed(20), c, Params{})
		if len(code) != 6 {
			t.Fatalf("counter %d: code %q", c, code)
		}
		found = code[0] == '0'
	}
	if !found {
		t.Error("no code with a leading zero among 200 counters; the padding is not exercised")
	}
	if Step(time.Unix(-5, 0), Params{}) != 0 || Step(time.Unix(59, 0), Params{}) != 1 || Step(time.Unix(59, 0), Params{Period: 60}) != 0 {
		t.Error("Step")
	}
}

func codeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// Adres otpauth:// jest budowany i czytany według Key Uri Format; odczyt adresu zbudowanego przez URI daje ten
// sam klucz.
// REQ: MFA-002
func TestURI(t *testing.T) {
	k := Key{Issuer: "Example Quality System", Account: "jan.kowalski@example.org", Secret: seed(20)}
	want := "otpauth://totp/Example%20Quality%20System:jan.kowalski@example.org?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" +
		"&issuer=Example+Quality+System&algorithm=SHA1&digits=6&period=30"
	if got := k.URI(); got != want {
		t.Errorf("URI:\n got %s\nwant %s", got, want)
	}
	if EncodeSecret(seed(20)) != "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" {
		t.Error("EncodeSecret")
	}
	for _, k := range []Key{
		k,
		{Account: "żółw & co/1?x=y#z", Secret: NewSecret()},
		{Issuer: "Ex & Co + 100%", Account: "a b", Secret: NewSecret(), Params: Params{Algorithm: SHA256, Digits: 8, Period: 60}},
		{Issuer: "X", Account: "y", Secret: []byte{1}, Params: Params{Algorithm: SHA512}},
	} {
		back, err := ParseURI(k.URI())
		k.Params, _ = k.Params.Normalized()
		if err != nil || back.Issuer != k.Issuer || back.Account != k.Account || string(back.Secret) != string(k.Secret) || back.Params != k.Params {
			t.Errorf("round trip of %q: %+v, %v", k.URI(), back, err)
		}
	}
	for name, bad := range map[string]Key{
		"no account":             {Issuer: "X", Secret: seed(20)},
		"no secret":              {Account: "a"},
		"a colon in the issuer":  {Issuer: "X:Y", Account: "a", Secret: seed(20)},
		"a colon in the account": {Account: "a:b", Secret: seed(20)},
		"unusable parameters":    {Account: "a", Secret: seed(20), Params: Params{Digits: 7}},
	} {
		if got := bad.URI(); got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
	// odmiany spotykane w praktyce
	for name, s := range map[string]string{
		"no issuer, defaults":                 "otpauth://totp/jan?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
		"a lower-case secret":                 "otpauth://totp/X:jan?secret=gezdgnbvgy3tqojqgezdgnbvgy3tqojq&issuer=X",
		"a padded secret":                     "otpauth://totp/X:jan?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ%3D%3D%3D%3D",
		"another order, lower-case algorithm": "otpauth://totp/X:%20jan?period=30&digits=6&algorithm=sha1&secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
		"an unknown parameter":                "otpauth://totp/X:jan?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&image=x",
	} {
		k, err := ParseURI(s)
		if err != nil || k.Account != "jan" || string(k.Secret) != string(seed(20)) || k.Params != (Params{SHA1, 6, 30}) {
			t.Errorf("%s: %+v, %v", name, k, err)
		}
	}
	for name, s := range map[string]string{
		"an HOTP key":                          "otpauth://hotp/X:jan?secret=GEZDGNBVGY3TQOJQ&counter=1",
		"another scheme":                       "https://totp/X:jan?secret=GEZDGNBVGY3TQOJQ",
		"no secret":                            "otpauth://totp/X:jan?issuer=X",
		"an empty secret":                      "otpauth://totp/X:jan?secret=",
		"a secret that is not Base32":          "otpauth://totp/X:jan?secret=GEZD1NBV",
		"a secret with a line break":           "otpauth://totp/X:jan?secret=GEZD%0AGNBV",
		"a repeated secret":                    "otpauth://totp/X:jan?secret=GEZDGNBV&secret=GEZDGNBVGY",
		"no account":                           "otpauth://totp/?secret=GEZDGNBV",
		"an empty account after the issuer":    "otpauth://totp/X:?secret=GEZDGNBV",
		"two colons":                           "otpauth://totp/X:a:b?secret=GEZDGNBV",
		"an issuer that contradicts the label": "otpauth://totp/X:jan?secret=GEZDGNBV&issuer=Y",
		"7 digits":                             "otpauth://totp/X:jan?secret=GEZDGNBV&digits=7",
		"digits that are not a number":         "otpauth://totp/X:jan?secret=GEZDGNBV&digits=six",
		"a period of 5 seconds":                "otpauth://totp/X:jan?secret=GEZDGNBV&period=5",
		"MD5":                                  "otpauth://totp/X:jan?secret=GEZDGNBV&algorithm=MD5",
		"user information":                     "otpauth://user@totp/X:jan?secret=GEZDGNBV",
		"a fragment":                           "otpauth://totp/X:jan?secret=GEZDGNBV#x",
		"malformed parameters":                 "otpauth://totp/X:jan?secret=GEZDGNBV&a=%zz",
		"too long":                             "otpauth://totp/X:jan?secret=GEZDGNBV&x=" + strings.Repeat("a", maxURI),
		"empty":                                "",
	} {
		k, err := ParseURI(s)
		if codeOf(err) != CodeURIInvalid || k.Account != "" || k.Secret != nil {
			t.Errorf("%s: %+v, %v", name, k, err)
		}
		if err != nil && strings.Contains(err.Error(), "GEZD") {
			t.Errorf("%s: the error repeats the secret", name)
		}
	}
}

func Example() {
	secret := []byte("12345678901234567890") // NewSecret() for a real account
	key := Key{Issuer: "Example", Account: "jan.kowalski@example.org", Secret: secret}
	fmt.Println(key.URI()) // show it as a QR code

	now := time.Unix(1111111109, 0)
	code := At(secret, now, Params{}) // what the authenticator application shows
	fmt.Println(code)

	step, ok := Check(secret, code, now.Add(20*time.Second), Params{}, 1)
	fmt.Println(step, ok) // remember the step: a later code must have a greater one
	// Output:
	// otpauth://totp/Example:jan.kowalski@example.org?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example&algorithm=SHA1&digits=6&period=30
	// 081804
	// 37037036 true
}

// TestURIBounds: najdłuższy klucz, jaki biblioteka zapisuje, daje adres w granicy czytania i czyta się z powrotem,
// także gdy każdy bajt nazw wymaga kodowania; klucz ponad granice nie jest zapisywany ani czytany (znalezisko
// fuzzingu z 2026-12-09).
// REQ: MFA-002 SAFE-005
func TestURIBounds(t *testing.T) {
	name := strings.Repeat(" ", MaxNameLength-1) + "!"
	k := Key{Issuer: name, Account: "!" + name[1:], Secret: bytes.Repeat([]byte{0xa5}, MaxSecretLength)}
	k.Params, _ = Params{Algorithm: SHA512, Digits: 8, Period: 120}.Normalized()
	u := k.URI()
	if u == "" || len(u) > maxURI {
		t.Fatalf("the longest key gives an address of %d characters, limit %d", len(u), maxURI)
	}
	back, err := ParseURI(u)
	if err != nil || back.Issuer != k.Issuer || back.Account != k.Account || !bytes.Equal(back.Secret, k.Secret) || back.Params != k.Params {
		t.Fatalf("the longest key read back as %v", err)
	}
	for _, long := range []Key{
		{Issuer: name + "x", Account: "a", Secret: []byte{1}},
		{Account: name + "x", Secret: []byte{1}},
		{Account: "a", Secret: make([]byte, MaxSecretLength+1)},
	} {
		if long.URI() != "" {
			t.Errorf("a key over the bounds was written (issuer %d, account %d, secret %d bytes)", len(long.Issuer), len(long.Account), len(long.Secret))
		}
	}
	for _, s := range []string{
		"otpauth://totp/" + strings.Repeat("a", MaxNameLength+1) + "?secret=GEZDGNBV",
		"otpauth://totp/a?secret=GEZDGNBV&issuer=" + strings.Repeat("i", MaxNameLength+1),
		"otpauth://totp/a?secret=" + EncodeSecret(make([]byte, MaxSecretLength+1)),
	} {
		if _, err := ParseURI(s); codeOf(err) != CodeURIInvalid {
			t.Errorf("an address over the bounds was read: %v", err)
		}
	}
}
