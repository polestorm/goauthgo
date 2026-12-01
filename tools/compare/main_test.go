package main

import (
	"bytes"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"
)

// Krótka wersja porównania: te same losowe wejścia dają w obu implementacjach równe wyniki. Pełny przebieg
// (10⁵ wejść) uruchamia polecenie, a jego wynik leży w docs/results/.
func TestRandomInputs(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 0))
	n := 2000
	if testing.Short() {
		n = 200
	}
	for i := 0; i < n; i++ {
		in := randomInput(r)
		if got, want := ownKey(in), referenceKey(in); !bytes.Equal(got, want) {
			t.Fatalf("%v: own %x, reference %x", in, got, want)
		}
	}
}

// Plik korpusu w repozytorium jest dokładnie tym, co narzędzie zapisuje: hasze pochodzą z x/crypto, a nie
// z naszej implementacji, i dają się odtworzyć.
func TestCorpusReproducible(t *testing.T) {
	committed, err := os.ReadFile(filepath.Join("..", "..", "password", "testdata", "gopasshashgo.txt"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "corpus.txt")
	if err := writeCorpus(path, 48, 20261201); err != nil {
		t.Fatal(err)
	}
	fresh, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.ReplaceAll(committed, []byte("\r\n"), []byte("\n")), fresh) {
		t.Error("password/testdata/gopasshashgo.txt differs from what the tool writes; run: go -C tools/compare run . -corpus 48")
	}
}
