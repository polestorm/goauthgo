package password

import (
	"strings"
	"testing"
)

// FuzzParsePHC: parser napisów PHC nie panikuje dla żadnego wejścia; to, co przyjmuje, ma parametry w granicach
// i składa się z powrotem w ten sam napis (postać kanoniczna jest jedna); każde odrzucenie ma kod z katalogu.
// Kosztowne haszowanie nie jest tu uruchamiane.
// REQ: SAFE-005 PWD-002
func FuzzParsePHC(f *testing.F) {
	for _, s := range []string{
		"",
		"$",
		"$argon2id",
		"$argon2id$v=19$m=65536,t=1,p=4$JRHbhiRW2ixD5s/eB5d/5g$1f9OVmhT1NnatTpTsZyE4hcLW0pDAA8++InO45jiIJ4",
		"$argon2id$v=19$m=65536,t=2,p=1$gZiV/M1gPc22ElAH/Jh1Hw$CWOrkoo7oJBQ/iyh7uJ0LO2aLEfrHwTWllSAxT0zRno",
		"$argon2id$v=19$m=8,t=1,p=1$AAAAAAAAAAA$AAAAAAAAAAAAAAAA",
		"$argon2id$v=16$m=8,t=1,p=1$AAAAAAAAAAA$AAAAAAAAAAAAAAAA",
		"$argon2id$m=8,t=1,p=1$AAAAAAAAAAA$AAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=8,t=1,p=1,keyid=AQID,data=AQID$AAAAAAAAAAA$AAAAAAAAAAAAAAAA",
		"$argon2i$v=19$m=8,t=1,p=1$AAAAAAAAAAA$AAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=4294967295,t=4294967295,p=255$AAAAAAAAAAA$AAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=08,t=1,p=1$AAAAAAAAAAA=$AAAAAAAAAAAAAAAB",
		"$argon2id$v=19$m=8,t=1,p=1$AAAAAAAAAAA$AAAAAAAAAAAAAAAA\n",
		"$argon2id$v=19$m=8,t=1,p=1$AAAAA\nAAAAAA$AAAAAAAA\rAAAAAAAA",
		"$2b$12$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		h, err := parsePHC(s)
		if err != nil {
			if h != nil {
				t.Fatal("a result next to an error")
			}
			switch err.Code {
			case CodeHashMalformed, CodeHashUnsupported, CodeHashParameters:
			default:
				t.Fatalf("code %q", err.Code)
			}
			if len(s) > 8 && strings.Contains(err.Error(), s) {
				t.Fatal("the error repeats the input")
			}
			return
		}
		if got := h.encode(); got != s {
			t.Fatalf("accepted %q, which is written canonically as %q", s, got)
		}
		if !h.params.valid() || len(h.salt) < minSalt || len(h.salt) > maxSalt || len(h.digest) < minDigest || len(h.digest) > maxDigest {
			t.Fatalf("accepted parameters outside the bounds: %+v", h.params)
		}
	})
}
