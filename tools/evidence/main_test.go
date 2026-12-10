package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Narzędzie czyta wymagania, mapę norm i odwołania z testów prawdziwego repozytorium.
func TestReadsRepository(t *testing.T) {
	root := filepath.Join("..", "..")
	reqs, err := readRequirements(root)
	if err != nil || len(reqs) < 90 {
		t.Fatalf("%d requirements, %v", len(reqs), err)
	}
	stds, err := readStandards(root)
	if err != nil || len(stds) < 100 {
		t.Fatalf("%d rows of the standards map, %v", len(stds), err)
	}
	for _, s := range stds {
		if len(s.refs) == 0 {
			t.Errorf("%s points to nothing", s.id)
		}
	}
	refs := map[string][]testRef{}
	if err := scanTests(root, ".", refs); err != nil {
		t.Fatal(err)
	}
	if got := refs["SAFE-009"]; len(got) != 1 || got[0].name != "TestAttackCatalog" || got[0].pkg != "internal/attack" {
		t.Errorf("SAFE-009: %+v", got)
	}
	for id, list := range refs {
		for _, r := range list {
			if strings.HasPrefix(r.file, "tools/") || strings.HasPrefix(r.file, "adapters/") {
				t.Errorf("%s: the scan of the root module went into another module: %s", id, r.file)
			}
		}
	}
}

// Pakiet dowodów kończy się błędem, gdy przyjęte wymaganie nie ma testu, który przeszedł.
func TestMissingTestFails(t *testing.T) {
	root := t.TempDir()
	write := func(name, text string) {
		p := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.org/x\n\ngo 1.26\n")
	write("requirements/x.md", "Status: przyjęte\n\n| Id | Wymaganie |\n|---|---|\n| XXX-001 | ma test |\n| XXX-002 | nie ma testu |\n")
	write("requirements/standards.md", "| Id | Punkt | Treść | Realizacja |\n|---|---|---|---|\n| STD-001 | P 1 | t | XXX-001 |\n| STD-002 | P 2 | t | CR-001 |\n")
	write("x_test.go", "package x\n\nimport \"testing\"\n\n// RE"+"Q: XXX-001\nfunc TestOne(t *testing.T) {}\n")
	for _, m := range []string{"tools/bench", "tools/fuzz", "tools/evidence", "tools/zap", "tools/pgtest"} {
		write(m+"/go.mod", "module example.org/x/"+m+"\n\ngo 1.26\n")
		write(m+"/x.go", "package x\n")
	}
	out := filepath.Join(root, "out", "evidence.md")
	err := run(root, out, false, false)
	if err == nil || !strings.Contains(err.Error(), "1 accepted") {
		t.Fatalf("a requirement without a test: %v", err)
	}
	b, _ := os.ReadFile(out)
	for _, want := range []string{"| XXX-001 | accepted | passed |", "| XXX-002 | accepted | no test |", "| STD-001 | P 1 | XXX-001 | passed |", "| STD-002 | P 2 | CR-001 | caller |"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the pack lacks %q:\n%s", want, b)
		}
	}
}
