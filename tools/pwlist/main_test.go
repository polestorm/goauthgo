package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestBuild(t *testing.T) {
	raw := "short\npassword\nPassword\nlongerpassword\r\nabc\xffdefgh\nzażółćgę\naaaaaaaa\n"
	want := "aaaaaaaa\nlongerpassword\npassword\nzażółćgę\n"
	if got := string(build([]byte(raw))); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// Lista w repozytorium jest dokładnie tym, co narzędzie buduje z pobranego źródła o sumie zapisanej w manifeście.
func TestCommittedListReproducible(t *testing.T) {
	root := filepath.Join("..", "..")
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(source)))
	if err != nil {
		t.Fatalf("%v\nfetch the source first: go -C tools/fetch run . -root ../..", err)
	}
	committed, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(target)))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.ReplaceAll(committed, []byte("\r\n"), []byte("\n")), build(raw)) {
		t.Error(target + " differs from what the tool builds; run: go -C tools/pwlist run . -root ../..")
	}
}
