// Polecenie compare porównuje Argon2id z tego modułu z golang.org/x/crypto/argon2 używanym jako czarna skrzynka
// (kryterium K2, ADR 0002): te same losowe wejścia, równe wyniki bajt po bajcie. Kodu x/crypto nie czytamy
// (docs/provenance.md); narzędzie tylko go wywołuje. Wejścia pochodzą z generatora o podanym ziarnie, więc
// przebieg da się powtórzyć.
//
//	go -C tools/compare run . -n 100000                  # porównanie na losowych wejściach
//	go -C tools/compare run . -corpus 48 -root ../..     # zapis korpusu haszy w formacie gopasshashgo
//
// Narzędzie jest osobnym modułem, bo x/crypto nie może być zależnością biblioteki.
package main

import (
	"bytes"
	"encoding/base64"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	own "github.com/polestorm/goauthgo/internal/argon2"
	"github.com/polestorm/goauthgo/internal/testkit"
	"golang.org/x/crypto/argon2"
)

// input to jedno wejście porównania. Sekretu i danych dodatkowych nie ma, bo x/crypto ich nie przyjmuje.
type input struct {
	password, salt []byte
	time, memory   uint32
	lanes          uint8
	keyLen         uint32
}

func (in input) String() string {
	return fmt.Sprintf("password=%x salt=%x t=%d m=%d p=%d T=%d", in.password, in.salt, in.time, in.memory, in.lanes, in.keyLen)
}

func ownKey(in input) []byte {
	return own.Key(&own.Input{Type: own.TypeID, Password: in.password, Salt: in.salt, Time: in.time,
		Memory: in.memory, Lanes: uint32(in.lanes), TagLength: in.keyLen})
}

func referenceKey(in input) []byte {
	return argon2.IDKey(in.password, in.salt, in.time, in.memory, in.lanes, in.keyLen)
}

// randomInput losuje wejście w zakresach RFC 9106 pkt 3.1, z małą pamięcią, żeby 10⁵ wejść zmieściło się
// w minutach: m od 8p do 8p+255 KiB, a co szesnaste wejście do 4 MiB.
func randomInput(r *rand.Rand) input {
	bytesOf := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		return b
	}
	in := input{
		password: bytesOf(r.IntN(130)),
		salt:     bytesOf(8 + r.IntN(57)),
		time:     1 + uint32(r.IntN(4)),
		lanes:    1 + uint8(r.IntN(8)),
		keyLen:   4 + uint32(r.IntN(125)),
	}
	in.memory = 8*uint32(in.lanes) + uint32(r.IntN(256))
	if r.IntN(16) == 0 {
		in.memory = 8*uint32(in.lanes) + uint32(r.IntN(4096))
	}
	return in
}

func main() {
	n := flag.Int("n", 100000, "number of random inputs to compare")
	seed := flag.Uint64("seed", 20261201, "seed of the input generator")
	corpus := flag.Int("corpus", 0, "write a corpus of this many hashes in the gopasshashgo format and exit")
	root := flag.String("root", "../..", "repository root")
	flag.Parse()

	if *corpus > 0 {
		if err := writeCorpus(filepath.Join(*root, "password", "testdata", "gopasshashgo.txt"), *corpus, *seed); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	fmt.Printf("compare: goauthgo internal/argon2 against golang.org/x/crypto/argon2 %s (black box)\n", referenceVersion())
	fmt.Printf("date %s, %s, %s/%s, %d CPUs, seed %d\n", time.Now().Format("2006-01-02"), runtime.Version(),
		runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), *seed)

	// wejścia powstają w jednym wątku, żeby ich kolejność nie zależała od planisty
	r := rand.New(rand.NewPCG(*seed, 0))
	inputs := make(chan input, 64)
	go func() {
		for i := 0; i < *n; i++ {
			inputs <- randomInput(r)
		}
		close(inputs)
	}()
	var mu sync.Mutex
	var mismatches []string
	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < runtime.NumCPU(); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for in := range inputs {
				if got, want := ownKey(in), referenceKey(in); !bytes.Equal(got, want) {
					mu.Lock()
					mismatches = append(mismatches, fmt.Sprintf("%v: own %x, reference %x", in, got, want))
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	fmt.Printf("random inputs: %d compared, %d differ (%s)\n", *n, len(mismatches), time.Since(start).Round(time.Second))

	// kilka wejść o parametrach używanych w praktyce, z pomiarem czasu obu implementacji (mediana z 5 przebiegów)
	fmt.Println("practical parameters (password 16 bytes, salt 16 bytes, tag 32 bytes; median of 5 runs):")
	for _, c := range []struct {
		t, m uint32
		p    uint8
	}{
		{1, 64 * 1024, 4}, {3, 64 * 1024, 4}, {2, 19 * 1024, 1}, {1, 256 * 1024, 1}, {1, 2 * 1024 * 1024, 4},
	} {
		in := input{password: []byte("0123456789abcdef"), salt: []byte("fedcba9876543210"), time: c.t, memory: c.m, lanes: c.p, keyLen: 32}
		equal := bytes.Equal(ownKey(in), referenceKey(in))
		if !equal {
			mismatches = append(mismatches, in.String())
		}
		fmt.Printf("  t=%d m=%d KiB p=%d: equal=%v, own %v, reference %v\n", c.t, c.m, c.p, equal,
			median(func() { ownKey(in) }), median(func() { referenceKey(in) }))
	}
	for _, m := range mismatches {
		fmt.Println("DIFFERENCE:", m)
	}
	if len(mismatches) > 0 {
		os.Exit(1)
	}
	fmt.Println("result: no differences")
}

func median(f func()) time.Duration {
	var d []time.Duration
	for i := 0; i < 5; i++ {
		start := time.Now()
		f()
		d = append(d, time.Since(start))
	}
	for i := range d {
		for j := i + 1; j < len(d); j++ {
			if d[j] < d[i] {
				d[i], d[j] = d[j], d[i]
			}
		}
	}
	return d[2].Round(time.Millisecond / 10)
}

func referenceVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if dep.Path == "golang.org/x/crypto" {
				return dep.Version
			}
		}
	}
	return "(unknown version)"
}

// writeCorpus zapisuje hasze haseł testkit.CorpusPassword(i) liczone przez x/crypto z parametrami i w formacie
// modułu gopasshashgo (m=65536, t=1, p=4, sól 16 bajtów, skrót 32 bajty). Plik zawiera tylko hasze; hasła są
// wyliczane, nie zapisane. Sól pochodzi z generatora o podanym ziarnie, więc plik da się odtworzyć.
func writeCorpus(path string, n int, seed uint64) error {
	r := rand.New(rand.NewPCG(seed, 1))
	var b strings.Builder
	fmt.Fprintf(&b, "# Hashes in the format of gopasshashgo, computed by golang.org/x/crypto/argon2 %s.\n", referenceVersion())
	b.WriteString("# Line i (from 0, comments not counted) is the hash of testkit.CorpusPassword(i).\n")
	fmt.Fprintf(&b, "# Written by: go -C tools/compare run . -corpus %d -seed %d\n", n, seed)
	for i := 0; i < n; i++ {
		salt := make([]byte, 16)
		for k := range salt {
			salt[k] = byte(r.Uint32())
		}
		const time, memory, threads, keyLen = 1, 64 * 1024, 4, 32
		hash := argon2.IDKey([]byte(testkit.CorpusPassword(i)), salt, time, memory, threads, keyLen)
		fmt.Fprintf(&b, "$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s\n", argon2.Version, memory, time, threads,
			base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(hash))
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(b.String()), 0o644)
}
