// Package argon2 liczy funkcję Argon2 w wersji 0x13 według RFC 9106, napisaną z tekstu RFC (ADR 0002,
// docs/provenance.md). Biblioteka używa tylko odmiany Argon2id; odmiany Argon2d i Argon2i są po to, żeby przeszły
// wszystkie wektory z RFC 9106 pkt 5, a kosztują kilka wierszy.
package argon2

import (
	"encoding/binary"
	"math/bits"
	"sync"

	"github.com/polestorm/goauthgo/internal/blake2b"
)

// Odmiany funkcji: wartość pola y z RFC 9106 pkt 3.1.
const (
	TypeD  = 0
	TypeI  = 1
	TypeID = 2
)

// Version to numer wersji v z RFC 9106 pkt 3.1.
const Version = 0x13

const (
	blockWords = 128 // blok pamięci: 1024 bajty jako 128 słów 64-bitowych (little endian)
	slices     = 4   // SL z RFC 9106 pkt 3.4
)

type block [blockWords]uint64

// Input to wejście funkcji (RFC 9106 pkt 3.1). Zakresy sprawdza wywołujący (pakiet password); Key przyjmuje,
// że Time ≥ 1, Lanes ≥ 1, Memory ≥ 8·Lanes i TagLength ≥ 4.
type Input struct {
	Type      uint32
	Password  []byte // P
	Salt      []byte // S
	Secret    []byte // K, opcjonalny
	Data      []byte // X, opcjonalne
	Time      uint32 // t: liczba przebiegów
	Memory    uint32 // m: pamięć w kibibajtach
	Lanes     uint32 // p: stopień równoległości
	TagLength uint32 // T
}

// Valid mówi, czy parametry mieszczą się w zakresach RFC 9106 pkt 3.1.
func (in *Input) Valid() bool {
	return in.Type <= TypeID && in.Time >= 1 && in.Lanes >= 1 && in.Lanes < 1<<24 &&
		uint64(in.Memory) >= 8*uint64(in.Lanes) && in.TagLength >= 4
}

// Key liczy znacznik (tag) o długości in.TagLength. Dla parametrów spoza zakresów zwraca nil.
func Key(in *Input) []byte {
	return key(in, nil)
}

// key liczy znacznik; trace, jeśli podany, dostaje pamięć po każdym przebiegu (testy porównują ją z wartościami
// pośrednimi z RFC 9106 pkt 5).
func key(in *Input, trace func(pass int, memory []block)) []byte {
	if !in.Valid() {
		return nil
	}
	h0 := initialHash(in)
	lanes := uint64(in.Lanes)
	total := 4 * lanes * (uint64(in.Memory) / (4 * lanes)) // m' z RFC 9106 pkt 3.2
	s := &state{
		typ: uint64(in.Type), passes: uint64(in.Time), lanes: lanes,
		laneLen: total / lanes, segLen: total / lanes / slices,
		mem: make([]block, total),
	}
	defer clear(s.mem)

	// pierwsze dwa bloki każdego pasa: H'(H_0 || LE32(kolumna) || LE32(pas))
	var seed [blake2b.Size + 8]byte
	copy(seed[:], h0[:])
	var raw [8 * blockWords]byte
	for lane := uint64(0); lane < lanes; lane++ {
		binary.LittleEndian.PutUint32(seed[blake2b.Size+4:], uint32(lane))
		for col := uint64(0); col < 2; col++ {
			binary.LittleEndian.PutUint32(seed[blake2b.Size:], uint32(col))
			longHash(raw[:], seed[:])
			b := &s.mem[lane*s.laneLen+col]
			for i := range b {
				b[i] = binary.LittleEndian.Uint64(raw[8*i:])
			}
		}
	}
	clear(seed[:])
	clear(h0[:])

	for pass := uint64(0); pass < s.passes; pass++ {
		for slice := uint64(0); slice < slices; slice++ {
			// odcinki jednego wycinka nie czytają się nawzajem, więc pasy liczą się równolegle
			if lanes == 1 {
				s.fillSegment(pass, 0, slice)
				continue
			}
			var wg sync.WaitGroup
			for lane := uint64(0); lane < lanes; lane++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					s.fillSegment(pass, lane, slice)
				}()
			}
			wg.Wait()
		}
		if trace != nil {
			trace(int(pass), s.mem)
		}
	}

	// blok końcowy: XOR ostatniej kolumny, potem H'
	final := s.mem[s.laneLen-1]
	for lane := uint64(1); lane < lanes; lane++ {
		last := &s.mem[lane*s.laneLen+s.laneLen-1]
		for i := range final {
			final[i] ^= last[i]
		}
	}
	for i, w := range final {
		binary.LittleEndian.PutUint64(raw[8*i:], w)
	}
	tag := make([]byte, in.TagLength)
	longHash(tag, raw[:])
	clear(raw[:])
	clear(final[:])
	return tag
}

// initialHash liczy H_0 z RFC 9106 pkt 3.2 (rysunek 1).
func initialHash(in *Input) [blake2b.Size]byte {
	d := blake2b.New(blake2b.Size, nil)
	var le [4]byte
	word := func(v uint32) {
		binary.LittleEndian.PutUint32(le[:], v)
		d.Write(le[:])
	}
	field := func(b []byte) {
		word(uint32(len(b)))
		d.Write(b)
	}
	word(in.Lanes)
	word(in.TagLength)
	word(in.Memory)
	word(in.Time)
	word(Version)
	word(in.Type)
	field(in.Password)
	field(in.Salt)
	field(in.Secret)
	field(in.Data)
	var h0 [blake2b.Size]byte
	d.Sum(h0[:0])
	d.Wipe()
	return h0
}

// longHash to funkcja H' o zmiennej długości wyniku z RFC 9106 pkt 3.3; wypełnia całe out (co najmniej 1 bajt).
func longHash(out, in []byte) {
	var le [4]byte
	binary.LittleEndian.PutUint32(le[:], uint32(len(out)))
	if len(out) <= blake2b.Size {
		d := blake2b.New(len(out), nil)
		d.Write(le[:])
		d.Write(in)
		d.Sum(out[:0])
		d.Wipe()
		return
	}
	var v [blake2b.Size]byte
	d := blake2b.New(blake2b.Size, nil)
	d.Write(le[:])
	d.Write(in)
	d.Sum(v[:0])
	d.Wipe()
	// z każdego V_i bierzemy pierwsze 32 bajty, dopóki zostaje więcej niż 64 bajty; ostatni skrót jest cały
	for len(out) > blake2b.Size {
		copy(out, v[:blake2b.Size/2])
		out = out[blake2b.Size/2:]
		size := blake2b.Size
		if len(out) <= blake2b.Size {
			size = len(out)
		}
		d := blake2b.New(size, nil)
		d.Write(v[:])
		d.Sum(v[:0])
	}
	copy(out, v[:len(out)])
	clear(v[:])
}

type state struct {
	typ, passes, lanes uint64
	laneLen, segLen    uint64 // q i q/SL z RFC 9106
	mem                []block
}

// fillSegment liczy bloki jednego odcinka (przecięcie pasa i wycinka) według RFC 9106 pkt 3.2 krok 5 i 6
// oraz pkt 3.4.
func (s *state) fillSegment(pass, lane, slice uint64) {
	// J_1 i J_2 niezależne od danych: Argon2i zawsze, Argon2id w pierwszej połowie pierwszego przebiegu
	independent := s.typ == TypeI || s.typ == TypeID && pass == 0 && slice < slices/2
	var input, addresses block
	if independent {
		input[0], input[1], input[2] = pass, lane, slice
		input[3], input[4], input[5] = uint64(len(s.mem)), s.passes, s.typ
	}
	nextAddresses := func() {
		input[6]++
		compress(&addresses, &zeroBlock, &input, false)
		compress(&addresses, &zeroBlock, &addresses, false)
	}
	start := uint64(0)
	if pass == 0 && slice == 0 {
		start = 2 // dwa pierwsze bloki pasa już są
		if independent {
			nextAddresses()
		}
	}
	for index := start; index < s.segLen; index++ {
		col := slice*s.segLen + index
		cur := lane*s.laneLen + col
		prev := cur - 1
		if col == 0 {
			prev = cur + s.laneLen - 1
		}
		var j uint64
		if independent {
			if index%blockWords == 0 {
				nextAddresses()
			}
			j = addresses[index%blockWords]
		} else {
			j = s.mem[prev][0]
		}
		j1, j2 := j&0xffffffff, j>>32

		refLane := j2 % s.lanes
		if pass == 0 && slice == 0 {
			refLane = lane
		}
		// |W|: liczba bloków, do których wolno się odwołać (RFC 9106 pkt 3.4.2)
		var w uint64
		if pass == 0 {
			w = slice * s.segLen // odcinki ukończone w tym przebiegu
		} else {
			w = s.laneLen - s.segLen // trzy ostatnie ukończone odcinki
		}
		if refLane == lane {
			w += index - 1 // bloki bieżącego odcinka bez poprzedniego
		} else if index == 0 {
			w--
		}
		x := j1 * j1 >> 32
		y := w * x >> 32
		zz := w - 1 - y
		// W zaczyna się od najstarszego odcinka: w pierwszym przebiegu od kolumny 0, potem od odcinka po bieżącym
		first := uint64(0)
		if pass != 0 {
			first = (slice + 1) * s.segLen
		}
		ref := refLane*s.laneLen + (first+zz)%s.laneLen
		compress(&s.mem[cur], &s.mem[prev], &s.mem[ref], pass != 0)
	}
}

var zeroBlock block

// compress to funkcja kompresji G z RFC 9106 pkt 3.5: out = G(x, y), a gdy xor, to out = G(x, y) XOR out
// (krok 6 z pkt 3.2). out może być tym samym blokiem co x albo y.
func compress(out, x, y *block, xor bool) {
	var r, z block
	for i := range r {
		r[i] = x[i] ^ y[i]
	}
	z = r
	// P na wierszach: rejestry R_8i … R_8i+7, czyli słowa 16i … 16i+15
	for i := 0; i < blockWords; i += 16 {
		permute(&z[i], &z[i+1], &z[i+2], &z[i+3], &z[i+4], &z[i+5], &z[i+6], &z[i+7],
			&z[i+8], &z[i+9], &z[i+10], &z[i+11], &z[i+12], &z[i+13], &z[i+14], &z[i+15])
	}
	// P na kolumnach: rejestry Q_i, Q_i+8, …, Q_i+56, czyli pary słów 2i i 2i+1 z każdego wiersza
	for i := 0; i < 16; i += 2 {
		permute(&z[i], &z[i+1], &z[i+16], &z[i+17], &z[i+32], &z[i+33], &z[i+48], &z[i+49],
			&z[i+64], &z[i+65], &z[i+80], &z[i+81], &z[i+96], &z[i+97], &z[i+112], &z[i+113])
	}
	if xor {
		for i := range out {
			out[i] ^= z[i] ^ r[i]
		}
	} else {
		for i := range out {
			out[i] = z[i] ^ r[i]
		}
	}
}

// permute to permutacja P z RFC 9106 pkt 3.6 na szesnastu słowach v_0 … v_15.
func permute(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15 *uint64) {
	*v0, *v4, *v8, *v12 = gb(*v0, *v4, *v8, *v12)
	*v1, *v5, *v9, *v13 = gb(*v1, *v5, *v9, *v13)
	*v2, *v6, *v10, *v14 = gb(*v2, *v6, *v10, *v14)
	*v3, *v7, *v11, *v15 = gb(*v3, *v7, *v11, *v15)
	*v0, *v5, *v10, *v15 = gb(*v0, *v5, *v10, *v15)
	*v1, *v6, *v11, *v12 = gb(*v1, *v6, *v11, *v12)
	*v2, *v7, *v8, *v13 = gb(*v2, *v7, *v8, *v13)
	*v3, *v4, *v9, *v14 = gb(*v3, *v4, *v9, *v14)
}

// gb to funkcja GB z RFC 9106 pkt 3.6: mieszanie BLAKE2b z dodanym mnożeniem młodszych połówek słów.
func gb(a, b, c, d uint64) (uint64, uint64, uint64, uint64) {
	a += b + 2*uint64(uint32(a))*uint64(uint32(b))
	d = bits.RotateLeft64(d^a, -32)
	c += d + 2*uint64(uint32(c))*uint64(uint32(d))
	b = bits.RotateLeft64(b^c, -24)
	a += b + 2*uint64(uint32(a))*uint64(uint32(b))
	d = bits.RotateLeft64(d^a, -16)
	c += d + 2*uint64(uint32(c))*uint64(uint32(d))
	b = bits.RotateLeft64(b^c, -63)
	return a, b, c, d
}
