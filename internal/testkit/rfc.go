package testkit

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// Fetched czyta plik danych testowych pobranych narzędziem tools/fetch (testdata/fetched/...). Brak pliku jest
// błędem testu z poleceniem pobrania, a nie pominięciem: brak danych nie może wyglądać jak zgodność
// (testdata/README.md).
func Fetched(t testing.TB, rel string) string {
	t.Helper()
	_, self, _, _ := runtime.Caller(0)
	root := filepath.Dir(filepath.Dir(filepath.Dir(self)))
	b, err := os.ReadFile(filepath.Join(root, "testdata", "fetched", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("%v; fetch the test data first: go -C tools/fetch run . -root ../..", err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

var pageBreak = regexp.MustCompile(`\n+[^\n]*\[Page \d+\]\n\f\n[^\n]*\n+`)

// RFCText zwraca tekst RFC bez stopek i nagłówków stron, żeby przykład przecięty granicą strony dał się wyciąć
// jednym wyrażeniem.
func RFCText(t testing.TB, name string) string {
	t.Helper()
	return pageBreak.ReplaceAllString(Fetched(t, "rfc/"+name), "\n")
}

// Section zwraca fragment tekstu od ostatniego wiersza równego from (po przycięciu spacji) do pierwszego
// późniejszego wiersza równego to. Ostatniego, bo spis treści nowszych RFC powtarza nagłówki bez numerów stron.
func Section(t testing.TB, text, from, to string) string {
	t.Helper()
	find := func(s, heading string, last bool) int {
		off, found := 0, -1
		for _, line := range strings.SplitAfter(s, "\n") {
			if strings.TrimSpace(line) == heading {
				found = off
				if !last {
					break
				}
			}
			off += len(line)
		}
		return found
	}
	i := find(text, from, true)
	if i < 0 {
		t.Fatalf("heading %q not found", from)
	}
	rest := text[i:]
	rest = rest[strings.Index(rest, from)+len(from):]
	j := find(rest, to, false)
	if j < 0 {
		t.Fatalf("heading %q not found after %q", to, from)
	}
	return rest[:j]
}

// Hex dekoduje bajty zapisane szesnastkowo, z dowolnymi odstępami i podziałem na wiersze.
func Hex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}
