package totp

import (
	"bytes"
	"testing"
)

// FuzzParseOTPAuth: dowolny napis nie powoduje paniki; odrzucenie ma stały kod i nie zwraca danych; adres
// przyjęty daje klucz o parametrach w granicach, a adres zbudowany z tego klucza czyta się z powrotem do tego
// samego klucza.
// REQ: SAFE-005 MFA-002
func FuzzParseOTPAuth(f *testing.F) {
	for _, s := range []string{
		"otpauth://totp/Example:jan%40example.org?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example&algorithm=SHA1&digits=6&period=30",
		"otpauth://totp/jan?secret=gezdgnbv", "otpauth://totp/X:%20jan?secret=GEZDGNBV%3D%3D&digits=8&period=60&algorithm=sha512",
		"otpauth://hotp/X:jan?secret=GEZDGNBV&counter=1", "otpauth://totp/?secret=GEZDGNBV", "otpauth://totp/a:b:c?secret=GEZDGNBV",
		"otpauth://totp/X:jan?secret=GEZD%0AGNBV", "otpauth://totp/X:jan?secret=GEZDGNBV&secret=GEZDGNBV", "", "otpauth:", "otpauth://totp/%zz?secret=A",
		"otpauth://totp/X%3Ajan?secret=GEZDGNBV&issuer=X", "otpauth://totp//x?secret=GEZDGNBV",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		k, err := ParseURI(s)
		if err != nil {
			if codeOf(err) != CodeURIInvalid || k.Account != "" || k.Issuer != "" || k.Secret != nil {
				t.Fatalf("refusal: %+v, %v", k, err)
			}
			return
		}
		if p, ok := k.Params.Normalized(); !ok || p != k.Params || len(k.Secret) == 0 || k.Account == "" {
			t.Fatalf("accepted an unusable key: %+v", k)
		}
		again := k.URI()
		if again == "" {
			t.Fatalf("an accepted key cannot be written: %+v", k)
		}
		back, err := ParseURI(again)
		if err != nil || back.Issuer != k.Issuer || back.Account != k.Account || !bytes.Equal(back.Secret, k.Secret) || back.Params != k.Params {
			t.Fatalf("%q read back as %+v, %v; want %+v", again, back, err, k)
		}
	})
}
