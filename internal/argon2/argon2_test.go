package argon2

import (
	"bytes"
	"encoding/base64"
	"regexp"
	"strconv"
	"testing"

	"github.com/polestorm/goauthgo/internal/testkit"
)

// rfcVector to jeden wektor z RFC 9106 pkt 5, wycięty z pobranego tekstu.
type rfcVector struct {
	name    string
	in      Input
	preHash []byte
	blocks  map[int]map[[2]int]uint64 // przebieg → (blok, słowo) → wartość
	tag     []byte
}

func rfcVectors(t *testing.T) []rfcVector {
	text := testkit.RFCText(t, "rfc9106.txt")
	sections := []struct {
		name, from, to string
		typ            uint32
	}{
		{"Argon2d", "5.1.  Argon2d Test Vectors", "5.2.  Argon2i Test Vectors", TypeD},
		{"Argon2i", "5.2.  Argon2i Test Vectors", "5.3.  Argon2id Test Vectors", TypeI},
		{"Argon2id", "5.3.  Argon2id Test Vectors", "6.  IANA Considerations", TypeID},
	}
	num := func(s, re string) uint32 {
		m := regexp.MustCompile(re).FindStringSubmatch(s)
		if m == nil {
			t.Fatalf("%s not found", re)
		}
		n, err := strconv.ParseUint(m[1], 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		return uint32(n)
	}
	// pole szesnastkowe: bajty po etykiecie aż do następnej etykiety (wiersz z dwukropkiem) albo pustego wiersza
	hexField := func(s, label string, n int) []byte {
		m := regexp.MustCompile(regexp.QuoteMeta(label) + `((?:\s+[0-9a-f]{2})+)`).FindStringSubmatch(s)
		if m == nil {
			t.Fatalf("%s not found", label)
		}
		b := testkit.Hex(t, m[1])
		if n >= 0 && len(b) != n {
			t.Fatalf("%s has %d bytes, the RFC announces %d", label, len(b), n)
		}
		return b
	}
	lenOf := func(s, label string) int {
		return int(num(s, regexp.QuoteMeta(label)+`\[(\d+)\]:`))
	}
	var out []rfcVector
	for _, sec := range sections {
		s := testkit.Section(t, text, sec.from, sec.to)
		if v := num(s, `version number (\d+)`); v != Version {
			t.Fatalf("%s: version %d", sec.name, v)
		}
		v := rfcVector{name: sec.name, blocks: map[int]map[[2]int]uint64{}}
		v.in = Input{
			Type:      sec.typ,
			Memory:    num(s, `Memory: (\d+) KiB`),
			Time:      num(s, `Passes: (\d+)`),
			Lanes:     num(s, `Parallelism: (\d+) lanes`),
			TagLength: num(s, `Tag length: (\d+) bytes`),
			Password:  hexField(s, "Password["+strconv.Itoa(lenOf(s, "Password"))+"]:", lenOf(s, "Password")),
			Salt:      hexField(s, "Salt["+strconv.Itoa(lenOf(s, "Salt"))+"]:", lenOf(s, "Salt")),
			Secret:    hexField(s, "Secret["+strconv.Itoa(lenOf(s, "Secret"))+"]:", lenOf(s, "Secret")),
			Data:      hexField(s, "Associated data["+strconv.Itoa(lenOf(s, "Associated data"))+"]:", lenOf(s, "Associated data")),
		}
		v.preHash = hexField(s, "Pre-hashing digest:", 64)
		v.tag = hexField(s, "Tag:", int(v.in.TagLength))
		passes := regexp.MustCompile(`After pass (\d+):`).FindAllStringSubmatchIndex(s, -1)
		for i, p := range passes {
			end := len(s)
			if i+1 < len(passes) {
				end = passes[i+1][0]
			}
			pass, _ := strconv.Atoi(s[p[2]:p[3]])
			v.blocks[pass] = map[[2]int]uint64{}
			for _, m := range regexp.MustCompile(`Block (\d{4}) \[\s*(\d+)\]: ([0-9a-f]{16})`).FindAllStringSubmatch(s[p[1]:end], -1) {
				b, _ := strconv.Atoi(m[1])
				w, _ := strconv.Atoi(m[2])
				val, _ := strconv.ParseUint(m[3], 16, 64)
				v.blocks[pass][[2]int{b, w}] = val
			}
			if len(v.blocks[pass]) != 8 {
				t.Fatalf("%s pass %d: %d block words in the RFC text", sec.name, pass, len(v.blocks[pass]))
			}
		}
		if len(v.blocks) != int(v.in.Time) {
			t.Fatalf("%s: %d passes listed for t=%d", sec.name, len(v.blocks), v.in.Time)
		}
		out = append(out, v)
	}
	return out
}

// Wektory z RFC 9106 pkt 5 dla Argon2d, Argon2i i Argon2id: skrót wstępny H_0, słowa pamięci po każdym przebiegu
// i znacznik. Wszystko wycięte z pobranego tekstu RFC.
// REQ: PWD-001
func TestVectors(t *testing.T) {
	for _, v := range rfcVectors(t) {
		t.Run(v.name, func(t *testing.T) {
			if h0 := initialHash(&v.in); !bytes.Equal(h0[:], v.preHash) {
				t.Errorf("pre-hashing digest %x, want %x", h0, v.preHash)
			}
			checked := 0
			tag := key(&v.in, func(pass int, mem []block) {
				for at, want := range v.blocks[pass] {
					checked++
					if got := mem[at[0]][at[1]]; got != want {
						t.Errorf("pass %d block %04d [%3d] = %016x, want %016x", pass, at[0], at[1], got, want)
					}
				}
			})
			if checked != 8*int(v.in.Time) {
				t.Errorf("%d block words checked", checked)
			}
			if !bytes.Equal(tag, v.tag) {
				t.Errorf("tag %x, want %x", tag, v.tag)
			}
			if again := Key(&v.in); !bytes.Equal(again, v.tag) {
				t.Errorf("Key gives %x, want %x", again, v.tag)
			}
		})
	}
}

// Przykład ze specyfikacji formatu napisów PHC: Argon2id z sekretem, jeden pas, 64 MiB. Hasło, sekret i napis
// wycięte z pobranego tekstu specyfikacji; sól pochodzi z napisu.
// REQ: PWD-001
func TestPHCSpecExample(t *testing.T) {
	spec := testkit.Fetched(t, "phc/phc-strings.md")
	field := func(label string) string {
		m := regexp.MustCompile(`\* ` + label + ": `([^`]+)`").FindStringSubmatch(spec)
		if m == nil {
			t.Fatalf("%s not found in the PHC specification", label)
		}
		return m[1]
	}
	m := regexp.MustCompile("`\\$argon2id\\$v=19\\$m=(\\d+),t=(\\d+),p=(\\d+)\\$([A-Za-z0-9+/]+)\\$([A-Za-z0-9+/]+)`").FindStringSubmatch(spec)
	if m == nil {
		t.Fatal("example hash string not found in the PHC specification")
	}
	atoi := func(s string) uint32 {
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		return uint32(n)
	}
	if m[1] != field("Memory cost") || m[2] != field("Time cost") || m[3] != field("Parallelism cost") || field("Variant") != "argon2id" {
		t.Fatalf("the example string and its description disagree: %v", m)
	}
	salt, err := base64.RawStdEncoding.Strict().DecodeString(m[4])
	if err != nil {
		t.Fatal(err)
	}
	want, err := base64.RawStdEncoding.Strict().DecodeString(m[5])
	if err != nil {
		t.Fatal(err)
	}
	got := Key(&Input{
		Type: TypeID, Password: []byte(field("Password")), Salt: salt, Secret: []byte(field("Secret")),
		Memory: atoi(m[1]), Time: atoi(m[2]), Lanes: atoi(m[3]), TagLength: uint32(len(want)),
	})
	if !bytes.Equal(got, want) {
		t.Errorf("tag %x, want %x", got, want)
	}
}

// Wynik nie zależy od kolejności, w jakiej planista uruchamia pasy, a pamięć m jest zaokrąglana w dół do
// wielokrotności 4p (RFC 9106 pkt 3.2), więc sąsiednie wartości m dają różne znaczniki tylko przez pole m w H_0.
// REQ: PWD-001
func TestDeterministic(t *testing.T) {
	in := Input{Type: TypeID, Password: []byte("password"), Salt: []byte("saltsaltsaltsalt"), Time: 2, Memory: 259, Lanes: 8, TagLength: 32}
	first := Key(&in)
	for i := 0; i < 20; i++ {
		if got := Key(&in); !bytes.Equal(got, first) {
			t.Fatalf("run %d: %x, want %x", i, got, first)
		}
	}
	other := in
	other.Memory = 256
	if bytes.Equal(Key(&other), first) {
		t.Error("m=256 and m=259 give the same tag")
	}
}

// Długość znacznika: każda od 4 bajtów, także powyżej 64 (H' z łańcuchem skrótów); krótszy znacznik nie jest
// początkiem dłuższego, bo T wchodzi do H_0.
// REQ: PWD-001
func TestTagLengths(t *testing.T) {
	in := Input{Type: TypeID, Password: []byte("password"), Salt: []byte("saltsalt"), Time: 1, Memory: 8, Lanes: 1}
	seen := map[string]bool{}
	for _, n := range []uint32{4, 5, 31, 32, 33, 63, 64, 65, 96, 97, 128, 1000} {
		in.TagLength = n
		tag := Key(&in)
		if uint32(len(tag)) != n {
			t.Fatalf("T=%d: %d bytes", n, len(tag))
		}
		prefix := string(tag[:4])
		if seen[prefix] {
			t.Errorf("T=%d: tag starts like a tag of another length", n)
		}
		seen[prefix] = true
	}
}

// Parametry spoza zakresów RFC 9106 pkt 3.1 nie dają znacznika (i nie powodują paniki).
// REQ: PWD-001
func TestInvalidInput(t *testing.T) {
	ok := Input{Type: TypeID, Time: 1, Memory: 8, Lanes: 1, TagLength: 4}
	if Key(&ok) == nil {
		t.Fatal("the smallest valid input gives no tag")
	}
	for name, change := range map[string]func(*Input){
		"type":        func(in *Input) { in.Type = 3 },
		"time":        func(in *Input) { in.Time = 0 },
		"lanes":       func(in *Input) { in.Lanes = 0 },
		"lanes 2^24":  func(in *Input) { in.Lanes = 1 << 24; in.Memory = 1<<32 - 1 },
		"memory < 8p": func(in *Input) { in.Memory = 15; in.Lanes = 2 },
		"tag":         func(in *Input) { in.TagLength = 3 },
	} {
		in := ok
		change(&in)
		if Key(&in) != nil {
			t.Errorf("%s: invalid input gives a tag", name)
		}
	}
}
