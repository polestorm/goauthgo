package blake2b

import (
	"bytes"
	"math/big"
	"regexp"
	"strings"
	"testing"

	"github.com/polestorm/goauthgo/internal/testkit"
)

func sum(size int, key []byte, parts ...[]byte) []byte {
	d := New(size, key)
	for _, p := range parts {
		d.Write(p)
	}
	return d.Sum(nil)
}

// Wektor początkowy jest wyliczony z definicji (RFC 7693 pkt 2.6), a nie przepisany: część ułamkowa pierwiastka
// z i-tej liczby pierwszej razy 2⁶⁴.
// REQ: PWD-001
func TestIV(t *testing.T) {
	for i, p := range []int64{2, 3, 5, 7, 11, 13, 17, 19} {
		root := new(big.Int).Sqrt(new(big.Int).Lsh(big.NewInt(p), 128)) // floor(sqrt(p) * 2⁶⁴)
		want := new(big.Int).And(root, new(big.Int).SetUint64(^uint64(0))).Uint64()
		if iv[i] != want {
			t.Errorf("IV[%d] = %016x, want %016x", i, iv[i], want)
		}
	}
}

// Każdy wiersz SIGMA jest permutacją 0–15 i zgadza się z tabelą w pobranym tekście RFC 7693 pkt 2.7.
// REQ: PWD-001
func TestSigma(t *testing.T) {
	text := testkit.RFCText(t, "rfc7693.txt")
	rows := regexp.MustCompile(`SIGMA\[(\d)\] \|((?:\s+\d+){16}) \|`).FindAllStringSubmatch(text, -1)
	if len(rows) != 10 {
		t.Fatalf("%d SIGMA rows in the RFC text", len(rows))
	}
	for i, row := range rows {
		var seen [16]bool
		for j, f := range strings.Fields(row[2]) {
			if got := new(big.Int).SetUint64(uint64(sigma[i][j])).String(); got != f {
				t.Errorf("SIGMA[%d][%d] = %s, RFC has %s", i, j, got, f)
			}
			seen[sigma[i][j]] = true
		}
		for v, ok := range seen {
			if !ok {
				t.Errorf("SIGMA[%d] lacks %d", i, v)
			}
		}
	}
}

// Przykład z dodatku A: BLAKE2b-512("abc"), oczekiwany skrót wycięty z tekstu RFC.
// REQ: PWD-001
func TestExampleAbc(t *testing.T) {
	text := testkit.RFCText(t, "rfc7693.txt")
	m := regexp.MustCompile(`BLAKE2b-512\("abc"\) = ((?:[0-9A-F]{2}\s+){64})`).FindStringSubmatch(text)
	if m == nil {
		t.Fatal("example not found in the RFC text")
	}
	want := testkit.Hex(t, m[1])
	if got := sum(64, nil, []byte("abc")); !bytes.Equal(got, want) {
		t.Errorf("BLAKE2b-512(abc) = %x, want %x", got, want)
	}
}

// selftestSeq to ciąg z dodatku E RFC 7693 (generator Fibonacciego na liczbach 32-bitowych).
func selftestSeq(n int, seed uint32) []byte {
	out := make([]byte, n)
	a, b := 0xDEAD4BAD*seed, uint32(1)
	for i := range out {
		t := a + b
		a, b = b, t
		out[i] = byte(t >> 24)
	}
	return out
}

// Test własny z dodatku E: skrót ze skrótów 24 wiadomości, z kluczem i bez, o czterech długościach. Wynik
// oczekiwany wycięty z tekstu RFC. Obejmuje wiadomość pustą, granicę bloku (128, 129) i wiele bloków.
// REQ: PWD-001
func TestSelfTest(t *testing.T) {
	text := testkit.RFCText(t, "rfc7693.txt")
	m := regexp.MustCompile(`blake2b_res\[32\] = \{([^}]+)\}`).FindStringSubmatch(text)
	if m == nil {
		t.Fatal("blake2b_res not found in the RFC text")
	}
	want := testkit.Hex(t, strings.NewReplacer("0x", "", ",", " ").Replace(m[1]))
	grand := New(32, nil)
	for _, outLen := range []int{20, 32, 48, 64} {
		for _, inLen := range []int{0, 3, 128, 129, 255, 1024} {
			in := selftestSeq(inLen, uint32(inLen))
			grand.Write(sum(outLen, nil, in))
			grand.Write(sum(outLen, selftestSeq(outLen, uint32(outLen)), in))
		}
	}
	if got := grand.Sum(nil); !bytes.Equal(got, want) {
		t.Errorf("self-test = %x, want %x", got, want)
	}
}

// Podział wejścia na kawałki nie zmienia skrótu; Sum nie zmienia stanu.
// REQ: PWD-001
func TestChunking(t *testing.T) {
	in := selftestSeq(1000, 7)
	for _, key := range [][]byte{nil, selftestSeq(64, 9)} {
		for _, n := range []int{0, 1, 127, 128, 129, 256, 257, 1000} {
			want := sum(64, key, in[:n])
			for _, step := range []int{1, 7, 64, 128, 200} {
				d := New(64, key)
				for i := 0; i < n; i += step {
					d.Write(in[i:min(i+step, n)])
				}
				if got := d.Sum(nil); !bytes.Equal(got, want) {
					t.Errorf("n=%d step=%d key=%d: %x, want %x", n, step, len(key), got, want)
				}
				if again := d.Sum(nil); !bytes.Equal(again, want) {
					t.Errorf("n=%d step=%d: second Sum differs", n, step)
				}
			}
		}
	}
}

// Długości spoza RFC 7693 pkt 2.1 nie dają obiektu; Wipe zeruje stan.
// REQ: PWD-001
func TestLimits(t *testing.T) {
	if New(0, nil) != nil || New(65, nil) != nil || New(32, make([]byte, 65)) != nil {
		t.Error("New accepted a size outside RFC 7693")
	}
	d := New(32, []byte("key"))
	d.Write([]byte("data"))
	d.Wipe()
	if *d != (Digest{}) {
		t.Error("Wipe left state behind")
	}
}
