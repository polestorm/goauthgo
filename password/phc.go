package password

import (
	"encoding/base64"
	"strconv"
	"strings"
)

// phc to rozłożony napis PHC funkcji Argon2id w wersji 19.
type phc struct {
	params Params
	salt   []byte
	digest []byte
}

// b64 to kodowanie B64 ze specyfikacji napisów PHC: Base64 z RFC 4648 pkt 4 bez dopełnienia; Strict odrzuca
// niezerowe bity końcowe, więc każda wartość ma jeden zapis.
var b64 = base64.RawStdEncoding.Strict()

// maxEncoded to długość najdłuższego napisu, jaki parser przyjmuje: przedrostek, trzy parametry o największej
// liczbie cyfr, sól 48 bajtów (64 znaki) i skrót 64 bajtów (86 znaków).
const maxEncoded = len("$argon2id$v=19$m=4294967295,t=4294967295,p=255$") + 64 + 1 + 86

func (h *phc) encode() string {
	var b strings.Builder
	b.Grow(maxEncoded)
	b.WriteString("$argon2id$v=19$m=")
	b.WriteString(strconv.FormatUint(uint64(h.params.Memory), 10))
	b.WriteString(",t=")
	b.WriteString(strconv.FormatUint(uint64(h.params.Time), 10))
	b.WriteString(",p=")
	b.WriteString(strconv.FormatUint(uint64(h.params.Parallelism), 10))
	b.WriteByte('$')
	b.WriteString(b64.EncodeToString(h.salt))
	b.WriteByte('$')
	b.WriteString(b64.EncodeToString(h.digest))
	return b.String()
}

// parsePHC rozkłada napis PHC. Przyjmuje tylko postać kanoniczną napisu Argon2id w wersji 19 z parametrami
// w granicach opisanych w dokumentacji pakietu; encode wyniku jest wtedy równe wejściu.
func parsePHC(s string) (*phc, *Error) {
	malformed := func() (*phc, *Error) {
		return nil, fail(CodeHashMalformed, "the stored hash is not a canonical PHC string")
	}
	if len(s) > maxEncoded {
		return malformed()
	}
	parts := strings.Split(s, "$")
	// $id[$v=wersja][$parametry][$sól[$skrót]]: napis ze skrótem ma najwyżej sześć pól, pierwsze puste
	if len(parts) < 2 || len(parts) > 6 || parts[0] != "" || !identifier(parts[1]) {
		return malformed()
	}
	if parts[1] != "argon2id" {
		return nil, fail(CodeHashUnsupported, "the stored hash is not an Argon2id hash")
	}
	if len(parts) != 6 {
		// bez wersji (czyli wersja 16), bez soli albo bez skrótu
		if len(parts) == 5 && !strings.HasPrefix(parts[2], "v=") && strings.HasPrefix(parts[2], "m=") {
			return nil, fail(CodeHashUnsupported, "the stored hash has no Argon2 version (version 16 is not supported)")
		}
		return malformed()
	}
	version, ok := strings.CutPrefix(parts[2], "v=")
	if !ok || !decimal(version, 10) {
		return malformed()
	}
	if version != "19" {
		return nil, fail(CodeHashUnsupported, "the stored hash has an Argon2 version other than 19")
	}

	params := strings.Split(parts[3], ",")
	if len(params) < 3 {
		return malformed()
	}
	var values [3]uint64
	for i, name := range [3]string{"m=", "t=", "p="} {
		v, ok := strings.CutPrefix(params[i], name)
		maxDigits := 10
		if i == 2 {
			maxDigits = 3
		}
		if !ok || !decimal(v, maxDigits) {
			return malformed()
		}
		values[i], _ = strconv.ParseUint(v, 10, 64)
	}
	if len(params) > 3 {
		// keyid i data są w specyfikacji, ale ten pakiet nie ma klucza ani danych dodatkowych
		rest := params[3:]
		if strings.HasPrefix(rest[0], "keyid=") {
			rest = rest[1:]
		}
		if len(rest) > 0 && strings.HasPrefix(rest[0], "data=") {
			rest = rest[1:]
		}
		if len(rest) > 0 {
			return malformed()
		}
		return nil, fail(CodeHashUnsupported, "the stored hash has a key identifier or associated data")
	}

	h := &phc{}
	var ok1, ok2 bool
	if h.salt, ok1 = decodeB64(parts[4]); !ok1 {
		return malformed()
	}
	if h.digest, ok2 = decodeB64(parts[5]); !ok2 {
		return malformed()
	}
	outOfBounds := func() (*phc, *Error) {
		return nil, fail(CodeHashParameters, "the stored hash has parameters outside the accepted bounds")
	}
	m, t, p := values[0], values[1], values[2]
	if p < 1 || p > 255 || t < 1 || t > maxTime || m < 8*p || m > maxMemory {
		return outOfBounds()
	}
	if len(h.salt) < minSalt || len(h.salt) > maxSalt || len(h.digest) < minDigest || len(h.digest) > maxDigest {
		return outOfBounds()
	}
	h.params = Params{Memory: uint32(m), Time: uint32(t), Parallelism: uint8(p)}
	return h, nil
}

// decodeB64 dekoduje niepuste pole B64. Dekoder biblioteki standardowej pomija znaki CR i LF, więc alfabet jest
// sprawdzany osobno: inaczej napis z nowym wierszem w środku pola byłby przyjęty jako drugi zapis tej samej wartości.
func decodeB64(s string) ([]byte, bool) {
	if s == "" {
		return nil, false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/') {
			return nil, false
		}
	}
	b, err := b64.DecodeString(s)
	return b, err == nil
}

// identifier mówi, czy s jest nazwą funkcji według specyfikacji PHC: 1–32 znaków z [a-z0-9-].
func identifier(s string) bool {
	if len(s) < 1 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// decimal mówi, czy s jest kanonicznym zapisem dziesiętnym liczby nieujemnej o najwyżej maxDigits cyfrach:
// same cyfry, bez zera wiodącego.
func decimal(s string, maxDigits int) bool {
	if len(s) < 1 || len(s) > maxDigits || len(s) > 1 && s[0] == '0' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
