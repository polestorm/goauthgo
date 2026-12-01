// Polecenie pwlist odtwarza osadzoną listę haseł popularnych (password/common.txt) z pobranego źródła
// (testdata/sources.json, zestaw „passwords”; ADR 0004 pkt 2).
//
//	go -C tools/pwlist run . -root ../..          # zapisuje password/common.txt
//	go -C tools/pwlist run . -root ../.. -check   # sprawdza, że plik w repozytorium jest równy odtworzonemu
//
// Reguła wyboru: wiersze źródła w kolejności częstości; hasło musi być poprawnym UTF-8 i mieć co najmniej
// minLength punktów kodowych (najniższa długość, jaką dopuszcza polityka, PWD-005); wielkość liter jest sprowadzana
// do małych, powtórzenia odpadają; bierzemy pierwsze count pozycji i sortujemy je bajtowo.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	source    = "testdata/fetched/passwords/xato-net-10-million-passwords-100000.txt"
	target    = "password/common.txt"
	minLength = 8
	count     = 10000
)

func main() {
	root := flag.String("root", ".", "repository root")
	check := flag.Bool("check", false, "compare the committed list with a fresh one instead of writing it")
	flag.Parse()
	raw, err := os.ReadFile(filepath.Join(*root, filepath.FromSlash(source)))
	if err != nil {
		fmt.Fprintf(os.Stderr, "pwlist: %v\nfetch the source first: go -C tools/fetch run . -root ../..\n", err)
		os.Exit(1)
	}
	list := build(raw)
	path := filepath.Join(*root, filepath.FromSlash(target))
	if *check {
		committed, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "pwlist:", err)
			os.Exit(1)
		}
		if !bytes.Equal(bytes.ReplaceAll(committed, []byte("\r\n"), []byte("\n")), list) {
			fmt.Fprintln(os.Stderr, "pwlist: "+target+" differs from the list built from the source")
			os.Exit(1)
		}
		fmt.Println("ok:", target)
		return
	}
	if err := os.WriteFile(path, list, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "pwlist:", err)
		os.Exit(1)
	}
	fmt.Printf("%s: %d passwords, %d bytes\n", target, bytes.Count(list, []byte("\n")), len(list))
}

// build zwraca treść pliku listy: jedno hasło w wierszu, posortowane bajtowo, z końcowym znakiem nowego wiersza.
func build(raw []byte) []byte {
	seen := map[string]bool{}
	var picked []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if !utf8.ValidString(line) || utf8.RuneCountInString(line) < minLength {
			continue
		}
		line = strings.ToLower(line)
		if seen[line] {
			continue
		}
		seen[line] = true
		picked = append(picked, line)
		if len(picked) == count {
			break
		}
	}
	sort.Strings(picked)
	return []byte(strings.Join(picked, "\n") + "\n")
}
