package testkit

import (
	"crypto/sha256"
	"encoding/binary"
)

// CorpusPassword zwraca i-te hasło korpusu zgodności z gopasshashgo. Hasła są wyliczane, a nie zapisane w pliku
// (SAFE-007): plik korpusu zawiera tylko hasze, a test i narzędzie tools/compare odtwarzają hasła tą funkcją.
// Długości i alfabety zmieniają się z numerem: hasło puste, krótkie, dłuższe niż blok BLAKE2b, ASCII, polskie
// litery, znaki spoza BMP i dowolne bajty (także niepoprawne UTF-8).
func CorpusPassword(i int) string {
	lengths := []int{0, 1, 8, 15, 16, 31, 32, 63, 64, 72, 100, 127, 128, 129, 200, 500}
	alphabets := [][]string{
		split("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"),
		split("aąbcćdeęfghijklłmnńoóprsśtuwyzźżAĄBCĆDEĘŁŃÓŚŹŻ 0123456789"),
		split("🙂🔐🗝密碼пароль κωδικός"),
		nil, // dowolne bajty
	}
	n := lengths[i%len(lengths)]
	alphabet := alphabets[(i/len(lengths))%len(alphabets)]
	var out []byte
	var block [sha256.Size]byte
	for k := 0; k < n; k++ {
		if k%8 == 0 {
			var seed [16]byte
			binary.LittleEndian.PutUint64(seed[:], uint64(i))
			binary.LittleEndian.PutUint64(seed[8:], uint64(k))
			block = sha256.Sum256(append([]byte("goauthgo gopasshashgo corpus"), seed[:]...))
		}
		v := binary.LittleEndian.Uint32(block[4*(k%8):])
		if alphabet == nil {
			out = append(out, byte(v))
		} else {
			out = append(out, alphabet[int(v)%len(alphabet)]...)
		}
	}
	return string(out)
}

func split(s string) []string {
	var out []string
	for _, r := range s {
		out = append(out, string(r))
	}
	return out
}
