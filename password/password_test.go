package password

import (
	"encoding/base64"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/polestorm/goauthgo/internal/testkit"
)

// small to parametry do testów, w których koszt nie ma znaczenia.
var small = Params{Memory: 32, Time: 1, Parallelism: 2}

func codeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// Hash zapisuje skrót w formacie PHC z własną solą 16 bajtów i skrótem 32 bajtów; Verify przyjmuje właściwe hasło
// i odrzuca inne stałym kodem.
// REQ: PWD-002 PWD-003
func TestHashAndVerify(t *testing.T) {
	canonical := regexp.MustCompile(`^\$argon2id\$v=19\$m=32,t=1,p=2\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$`)
	seen := map[string]bool{}
	for _, pw := range []string{"", "correct horse battery staple", "zażółć gęślą jaźń", "\xff\x00\xfe", strings.Repeat("x", 1000)} {
		h, err := Hash(pw, small)
		if err != nil {
			t.Fatal(err)
		}
		if !canonical.MatchString(h) {
			t.Errorf("hash %q is not in the canonical PHC form", h)
		}
		parts := strings.Split(h, "$")
		if seen[parts[4]] {
			t.Errorf("salt %s used twice", parts[4])
		}
		seen[parts[4]] = true
		if err := Verify(pw, h); err != nil {
			t.Errorf("Verify of the right password: %v", err)
		}
		if err := Verify(pw+"x", h); codeOf(err) != CodeMismatch {
			t.Errorf("Verify of a wrong password: %v", err)
		}
	}
	// to samo hasło dwa razy: różne sole, różne napisy
	a, _ := Hash("same", small)
	b, _ := Hash("same", small)
	if a == b {
		t.Error("two hashes of one password are equal")
	}
}

// Hasło jest haszowane bajt po bajcie: bez normalizacji Unicode, bez obcinania i bez zmiany wielkości liter
// (ADR 0003 pkt 3).
// REQ: PWD-007
func TestPasswordIsBytes(t *testing.T) {
	composed, decomposed := "é", "é" // é w NFC i w NFD
	h, _ := Hash(composed, small)
	for name, other := range map[string]string{
		"NFD spelling": decomposed, "upper case": "É", "trailing space": composed + " ", "leading space": " " + composed,
	} {
		if err := Verify(other, h); codeOf(err) != CodeMismatch {
			t.Errorf("%s verifies against the hash of the NFC spelling: %v", name, err)
		}
	}
	long := strings.Repeat("a", 300)
	h, _ = Hash(long, small)
	if err := Verify(long[:299], h); codeOf(err) != CodeMismatch {
		t.Error("a password cut by one byte verifies: the password was truncated")
	}
}

// Parametry spoza granic nie dają skrótu; wartości brzegowe są przyjmowane.
// REQ: PWD-002
func TestHashParams(t *testing.T) {
	for _, p := range []Params{
		{}, {Memory: 64, Time: 1}, {Memory: 64, Parallelism: 1}, {Memory: 7, Time: 1, Parallelism: 1},
		{Memory: 31, Time: 1, Parallelism: 4}, {Memory: 64, Time: 256, Parallelism: 1},
		{Memory: 1<<21 + 1, Time: 1, Parallelism: 1},
	} {
		if h, err := Hash("password", p); codeOf(err) != CodeParamsInvalid || h != "" {
			t.Errorf("%+v: hash %q, error %v", p, h, err)
		}
	}
	for _, p := range []Params{{Memory: 8, Time: 1, Parallelism: 1}, {Memory: 2040, Time: 1, Parallelism: 255}, {Memory: 8, Time: 255, Parallelism: 1}} {
		h, err := Hash("password", p)
		if err != nil {
			t.Fatalf("%+v: %v", p, err)
		}
		if err := Verify("password", h); err != nil {
			t.Errorf("%+v: %v", p, err)
		}
	}
	if p := DefaultParams(); !p.valid() || p != (Params{Memory: 65536, Time: 3, Parallelism: 4}) {
		t.Errorf("DefaultParams = %+v", p)
	}
}

// Parser przyjmuje tylko postać kanoniczną napisu Argon2id w wersji 19 i parametry w granicach; każde odstępstwo
// ma stały kod. Napis bazowy jest liczony w teście.
// REQ: PWD-002
func TestParseRejects(t *testing.T) {
	salt := base64.RawStdEncoding.EncodeToString(make([]byte, 16))
	digest := base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	b64of := func(n int) string { return base64.RawStdEncoding.EncodeToString(make([]byte, n)) }
	good := "$argon2id$v=19$m=64,t=1,p=1$" + salt + "$" + digest
	if _, err := parsePHC(good); err != nil {
		t.Fatalf("base string rejected: %v", err)
	}
	cases := []struct {
		name, s string
		want    Code
	}{
		{"empty", "", CodeHashMalformed},
		{"no leading $", good[1:], CodeHashMalformed},
		{"text", "not a hash", CodeHashMalformed},
		{"only id", "$argon2id", CodeHashMalformed},
		{"no digest", "$argon2id$v=19$m=64,t=1,p=1$" + salt, CodeHashMalformed},
		{"empty digest", "$argon2id$v=19$m=64,t=1,p=1$" + salt + "$", CodeHashMalformed},
		{"empty salt", "$argon2id$v=19$m=64,t=1,p=1$$" + digest, CodeHashMalformed},
		{"extra field", good + "$x", CodeHashMalformed},
		{"trailing newline", good + "\n", CodeHashMalformed},
		{"leading space", " " + good, CodeHashMalformed},
		{"newline inside the salt", "$argon2id$v=19$m=64,t=1,p=1$" + salt[:10] + "\n" + salt[10:] + "$" + digest, CodeHashMalformed},
		{"carriage return inside the digest", "$argon2id$v=19$m=64,t=1,p=1$" + salt + "$" + digest[:10] + "\r" + digest[10:], CodeHashMalformed},
		{"upper case id", strings.Replace(good, "argon2id", "Argon2id", 1), CodeHashMalformed},
		{"argon2i", strings.Replace(good, "argon2id", "argon2i", 1), CodeHashUnsupported},
		{"argon2d", strings.Replace(good, "argon2id", "argon2d", 1), CodeHashUnsupported},
		{"other function", strings.Replace(good, "argon2id", "scrypt", 1), CodeHashUnsupported},
		{"bcrypt", "$2b$12$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234", CodeHashUnsupported},
		{"version 16", strings.Replace(good, "v=19", "v=16", 1), CodeHashUnsupported},
		{"no version", "$argon2id$m=64,t=1,p=1$" + salt + "$" + digest, CodeHashUnsupported},
		{"version 019", strings.Replace(good, "v=19", "v=019", 1), CodeHashMalformed},
		{"version empty", strings.Replace(good, "v=19", "v=", 1), CodeHashMalformed},
		{"version name", strings.Replace(good, "v=19", "V=19", 1), CodeHashMalformed},
		{"order t,m,p", strings.Replace(good, "m=64,t=1,p=1", "t=1,m=64,p=1", 1), CodeHashMalformed},
		{"missing p", strings.Replace(good, "m=64,t=1,p=1", "m=64,t=1", 1), CodeHashMalformed},
		{"leading zero", strings.Replace(good, "m=64", "m=064", 1), CodeHashMalformed},
		{"plus sign", strings.Replace(good, "m=64", "m=+64", 1), CodeHashMalformed},
		{"negative", strings.Replace(good, "t=1", "t=-1", 1), CodeHashMalformed},
		{"hex", strings.Replace(good, "m=64", "m=0x40", 1), CodeHashMalformed},
		{"space in number", strings.Replace(good, "m=64", "m= 64", 1), CodeHashMalformed},
		{"11 digits", strings.Replace(good, "m=64", "m=10000000000", 1), CodeHashMalformed},
		{"p of 4 digits", strings.Replace(good, "p=1", "p=1000", 1), CodeHashMalformed},
		{"empty value", strings.Replace(good, "t=1", "t=", 1), CodeHashMalformed},
		{"unknown parameter", strings.Replace(good, "p=1", "p=1,x=1", 1), CodeHashMalformed},
		{"keyid", strings.Replace(good, "p=1", "p=1,keyid=AQID", 1), CodeHashUnsupported},
		{"data", strings.Replace(good, "p=1", "p=1,data=AQID", 1), CodeHashUnsupported},
		{"keyid and data", strings.Replace(good, "p=1", "p=1,keyid=AQID,data=AQID", 1), CodeHashUnsupported},
		{"data before keyid", strings.Replace(good, "p=1", "p=1,data=AQID,keyid=AQID", 1), CodeHashMalformed},
		{"padded salt", "$argon2id$v=19$m=64,t=1,p=1$" + salt + "==$" + digest, CodeHashMalformed},
		{"url alphabet", "$argon2id$v=19$m=64,t=1,p=1$" + strings.Repeat("-", 22) + "$" + digest, CodeHashMalformed},
		{"salt length 1 mod 4", "$argon2id$v=19$m=64,t=1,p=1$" + salt[:21] + "$" + digest, CodeHashMalformed},
		{"non-zero trailing bits", "$argon2id$v=19$m=64,t=1,p=1$" + salt[:21] + "B$" + digest, CodeHashMalformed},
		{"too long", good + strings.Repeat("A", 200), CodeHashMalformed},
		{"p=0", strings.Replace(good, "p=1", "p=0", 1), CodeHashParameters},
		{"p=256", strings.Replace(good, "m=64,t=1,p=1", "m=4096,t=1,p=256", 1), CodeHashParameters},
		{"t=0", strings.Replace(good, "t=1", "t=0", 1), CodeHashParameters},
		{"t=256", strings.Replace(good, "t=1", "t=256", 1), CodeHashParameters},
		{"m below 8p", strings.Replace(good, "m=64,t=1,p=1", "m=15,t=1,p=2", 1), CodeHashParameters},
		{"m above 2 GiB", strings.Replace(good, "m=64", "m=2097153", 1), CodeHashParameters},
		{"m=4294967295", strings.Replace(good, "m=64", "m=4294967295", 1), CodeHashParameters},
		{"salt of 7 bytes", "$argon2id$v=19$m=64,t=1,p=1$" + b64of(7) + "$" + digest, CodeHashParameters},
		{"salt of 49 bytes", "$argon2id$v=19$m=64,t=1,p=1$" + b64of(49) + "$" + digest, CodeHashParameters},
		{"digest of 11 bytes", "$argon2id$v=19$m=64,t=1,p=1$" + salt + "$" + b64of(11), CodeHashParameters},
		{"digest of 65 bytes", "$argon2id$v=19$m=64,t=1,p=1$" + salt + "$" + b64of(65), CodeHashParameters},
	}
	for _, c := range cases {
		h, err := parsePHC(c.s)
		if err == nil || err.Code != c.want || h != nil {
			t.Errorf("%s: got %v, want %s", c.name, err, c.want)
			continue
		}
		if verr := Verify("password", c.s); codeOf(verr) != c.want {
			t.Errorf("%s: Verify gives %v, want %s", c.name, verr, c.want)
		}
		if strings.Contains(err.Error(), salt) || strings.Contains(err.Error(), digest) {
			t.Errorf("%s: the error repeats the hash", c.name)
		}
	}
	// wartości brzegowe granic są przyjmowane, a napis po rozłożeniu i złożeniu jest ten sam
	for _, s := range []string{
		good,
		"$argon2id$v=19$m=2097152,t=255,p=255$" + b64of(48) + "$" + b64of(64),
		"$argon2id$v=19$m=8,t=1,p=1$" + b64of(8) + "$" + b64of(12),
	} {
		h, err := parsePHC(s)
		if err != nil {
			t.Errorf("%s: %v", s, err)
		} else if h.encode() != s {
			t.Errorf("round trip of %s gives %s", s, h.encode())
		}
	}
}

// Każdy hasz z korpusu w formacie gopasshashgo, policzony przez x/crypto (tools/compare), weryfikuje się bez
// zmian; hasło sąsiedniego wiersza nie pasuje. Hasła korpusu są wyliczane, plik zawiera tylko hasze.
// REQ: PWD-002
func TestGopasshashgoCorpus(t *testing.T) {
	b, err := os.ReadFile("testdata/gopasshashgo.txt")
	if err != nil {
		t.Fatal(err)
	}
	var hashes []string
	for _, line := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		if line != "" && !strings.HasPrefix(line, "#") {
			hashes = append(hashes, line)
		}
	}
	if len(hashes) < 48 {
		t.Fatalf("only %d hashes in the corpus", len(hashes))
	}
	if testing.Short() {
		hashes = hashes[:8]
	}
	for i, h := range hashes {
		if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=1,p=4$") {
			t.Errorf("hash %d does not have the parameters of gopasshashgo", i)
		}
		if err := Verify(testkit.CorpusPassword(i), h); err != nil {
			t.Errorf("hash %d: %v", i, err)
		}
		if i%8 == 1 {
			if err := Verify(testkit.CorpusPassword(i+1), h); codeOf(err) != CodeMismatch {
				t.Errorf("hash %d verifies with the password of hash %d: %v", i, i+1, err)
			}
		}
	}
}

// Przykładowy napis ze specyfikacji PHC używa sekretu, którego ten pakiet nie ma: napis jest poprawny, więc wynik
// to niezgodność hasła, a nie błąd formatu.
// REQ: PWD-002
func TestPHCSpecExampleString(t *testing.T) {
	spec := testkit.Fetched(t, "phc/phc-strings.md")
	s := regexp.MustCompile("`(\\$argon2id\\$[^`]+)`").FindStringSubmatch(spec)
	if s == nil {
		t.Fatal("example hash string not found in the PHC specification")
	}
	h, err := parsePHC(s[1])
	if err != nil {
		t.Fatalf("the example of the specification is rejected: %v", err)
	}
	if h.encode() != s[1] {
		t.Errorf("round trip gives %s", h.encode())
	}
	if err := Verify("hunter2", s[1]); codeOf(err) != CodeMismatch {
		t.Errorf("Verify without the secret: %v", err)
	}
}

// Komunikat błędu ma stałą postać z kodem i nie zawiera hasła.
// REQ: API-005
func TestErrorText(t *testing.T) {
	h, _ := Hash("right", small)
	err := Verify("wrong-secret-value", h)
	if err == nil || err.Error() != "password: the password does not match [password-mismatch]" {
		t.Errorf("error text %q", err)
	}
	if strings.Contains(err.Error(), "wrong-secret-value") {
		t.Error("the error repeats the password")
	}
}
