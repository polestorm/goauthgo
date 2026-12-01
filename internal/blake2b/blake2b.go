// Package blake2b liczy skrót BLAKE2b według RFC 7693, napisany z tekstu RFC (ADR 0002, docs/provenance.md).
// Służy funkcji Argon2 (internal/argon2); obsługuje długość skrótu 1–64 bajtów i opcjonalny klucz 0–64 bajtów.
// Opcji spoza RFC (sól, personalizacja, tryb drzewa) nie ma.
package blake2b

import (
	"encoding/binary"
	"math/bits"
)

// BlockSize to długość bloku wiadomości w bajtach (bb w RFC 7693 pkt 2.1), Size to największa długość skrótu.
const (
	BlockSize = 128
	Size      = 64
)

// iv to wektor początkowy z RFC 7693 pkt 2.6: części ułamkowe pierwiastków kwadratowych pierwszych ośmiu liczb
// pierwszych (test TestIV wylicza je na nowo).
var iv = [8]uint64{
	0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
	0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
}

// sigma to permutacje słów wiadomości z RFC 7693 pkt 2.7; rundy 10 i 11 używają wierszy 0 i 1.
var sigma = [10][16]uint8{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
	{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
	{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
	{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
	{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
	{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
	{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
	{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
	{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
}

// Digest to stan obliczenia. Wartość zerowa nie nadaje się do użycia: tworzy ją New.
type Digest struct {
	h    [8]uint64
	t    uint64 // liczba bajtów przekazanych funkcji F; wejście dłuższe niż 2⁶⁴ bajtów nie jest obsługiwane
	buf  [BlockSize]byte
	n    int // zajęte bajty buf
	size int
}

// New zaczyna obliczenie skrótu o długości size bajtów (1–64) z kluczem key (0–64 bajtów, nil bez klucza).
// Wartości spoza zakresów są błędem wywołującego w tym module; New zwraca wtedy nil.
func New(size int, key []byte) *Digest {
	if size < 1 || size > Size || len(key) > Size {
		return nil
	}
	d := &Digest{h: iv, size: size}
	d.h[0] ^= 0x01010000 ^ uint64(len(key))<<8 ^ uint64(size)
	if len(key) > 0 {
		// klucz dopełniony zerami jest pierwszym blokiem (RFC 7693 pkt 3.3)
		copy(d.buf[:], key)
		d.n = BlockSize
	}
	return d
}

// Write dopisuje dane. Ostatni blok musi przejść przez F ze znacznikiem końca, więc pełny bufor jest przetwarzany
// dopiero wtedy, gdy przychodzą kolejne dane.
func (d *Digest) Write(p []byte) {
	for len(p) > 0 {
		if d.n == BlockSize {
			d.t += BlockSize
			compress(&d.h, &d.buf, d.t, false)
			d.n = 0
		}
		c := copy(d.buf[d.n:], p)
		d.n += c
		p = p[c:]
	}
}

// Sum dopisuje skrót do out i zwraca wynik. Nie zmienia stanu, więc po Sum wolno dalej pisać.
func (d *Digest) Sum(out []byte) []byte {
	h, buf := d.h, d.buf
	clear(buf[d.n:])
	compress(&h, &buf, d.t+uint64(d.n), true)
	var full [Size]byte
	for i, w := range h {
		binary.LittleEndian.PutUint64(full[8*i:], w)
	}
	out = append(out, full[:d.size]...)
	clear(buf[:])
	clear(full[:])
	return out
}

// Wipe zeruje stan, który może zawierać fragment hasła albo klucza.
func (d *Digest) Wipe() {
	*d = Digest{}
}

// compress to funkcja F z RFC 7693 pkt 3.2 dla licznika mieszczącego się w 64 bitach.
func compress(h *[8]uint64, block *[BlockSize]byte, t uint64, last bool) {
	var m [16]uint64
	for i := range m {
		m[i] = binary.LittleEndian.Uint64(block[8*i:])
	}
	var v [16]uint64
	copy(v[:8], h[:])
	copy(v[8:], iv[:])
	v[12] ^= t
	if last {
		v[14] = ^v[14]
	}
	for r := 0; r < 12; r++ {
		s := &sigma[r%10]
		g(&v, 0, 4, 8, 12, m[s[0]], m[s[1]])
		g(&v, 1, 5, 9, 13, m[s[2]], m[s[3]])
		g(&v, 2, 6, 10, 14, m[s[4]], m[s[5]])
		g(&v, 3, 7, 11, 15, m[s[6]], m[s[7]])
		g(&v, 0, 5, 10, 15, m[s[8]], m[s[9]])
		g(&v, 1, 6, 11, 12, m[s[10]], m[s[11]])
		g(&v, 2, 7, 8, 13, m[s[12]], m[s[13]])
		g(&v, 3, 4, 9, 14, m[s[14]], m[s[15]])
	}
	for i := range h {
		h[i] ^= v[i] ^ v[i+8]
	}
	clear(m[:])
	clear(v[:])
}

// g to funkcja mieszająca G z RFC 7693 pkt 3.1 (obroty w prawo o 32, 24, 16 i 63 bity).
func g(v *[16]uint64, a, b, c, d int, x, y uint64) {
	v[a] += v[b] + x
	v[d] = bits.RotateLeft64(v[d]^v[a], -32)
	v[c] += v[d]
	v[b] = bits.RotateLeft64(v[b]^v[c], -24)
	v[a] += v[b] + y
	v[d] = bits.RotateLeft64(v[d]^v[a], -16)
	v[c] += v[d]
	v[b] = bits.RotateLeft64(v[b]^v[c], -63)
}
