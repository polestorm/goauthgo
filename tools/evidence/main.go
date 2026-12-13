// Command evidence składa pakiet dowodów kryterium K9 (ADR 0001): dla każdego wymagania i każdego punktu normy
// pokazuje testy, które je sprawdzają, i wynik ich ostatniego przebiegu. Uruchamia testy samo (go test -json)
// i pisze jeden plik Markdown.
//
//	go -C tools/evidence run . -root ../.. -out ../../out/evidence/evidence.md
//
// Kończy się kodem 1, gdy jakieś przyjęte wymaganie nie ma testu, który przeszedł.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"
)

// requirement to jeden wiersz tabeli wymagań.
type requirement struct {
	id, text, file string
	accepted       bool
}

// testRef wskazuje funkcję testu, która powołuje się na wymaganie.
type testRef struct {
	module, pkg, name, file string
}

var (
	reqRow   = regexp.MustCompile(`^\| ([A-Z]+-\d{3}) \| (.*) \|$`)
	stdRow   = regexp.MustCompile(`^\| (STD-\d{3}) \| (.*?) \| (.*) \| (.*?) \|$`)
	idInText = regexp.MustCompile(`\b[A-Z]+-\d{3}\b`)
	funcLine = regexp.MustCompile(`^func ((?:Test|Fuzz|Example)\w*)\(`)
)

// readRequirements czyta tabele z requirements/*.md poza mapą norm.
func readRequirements(root string) ([]requirement, error) {
	files, err := filepath.Glob(filepath.Join(root, "requirements", "*.md"))
	if err != nil {
		return nil, err
	}
	var out []requirement
	for _, f := range files {
		base := filepath.Base(f)
		if base == "README.md" || base == "standards.md" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		accepted := false
		for _, line := range strings.Split(string(b), "\n") {
			switch strings.TrimSpace(line) {
			case "Status: przyjęte":
				accepted = true
			case "Status: szkic":
				accepted = false
			}
			if m := reqRow.FindStringSubmatch(line); m != nil {
				out = append(out, requirement{id: m[1], text: m[2], file: base, accepted: accepted})
			}
		}
	}
	return out, nil
}

// standard to jeden wiersz mapy norm.
type standard struct {
	id, point, text string
	refs            []string
}

func readStandards(root string) ([]standard, error) {
	b, err := os.ReadFile(filepath.Join(root, "requirements", "standards.md"))
	if err != nil {
		return nil, err
	}
	var out []standard
	for _, line := range strings.Split(string(b), "\n") {
		if m := stdRow.FindStringSubmatch(line); m != nil {
			out = append(out, standard{id: m[1], point: m[2], text: m[3], refs: idInText.FindAllString(m[4], -1)})
		}
	}
	return out, nil
}

// modules to moduły repozytorium z testami; ścieżka względem katalogu głównego.
func modules(root string, withPostgres, withBrowser bool) []string {
	list := []string{".", "tools/bench", "tools/fuzz", "tools/evidence", "tools/zap"}
	if withPostgres {
		list = append(list, "tools/pgtest")
	}
	if withBrowser {
		list = append(list, "tools/e2e")
	}
	if _, err := os.Stat(filepath.Join(root, "adapters", "gosigngo", "go.mod")); err == nil {
		list = append(list, "adapters/gosigngo")
	}
	return list
}

// scanTests zbiera odwołania „// REQ:” z plików testów modułu: identyfikator wymagania → testy.
func scanTests(root, module string, refs map[string][]testRef) error {
	dir := filepath.Join(root, module)
	return filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			nested := p != dir && fileExists(filepath.Join(p, "go.mod"))
			if nested || name == "testdata" || name == "out" || name == "ref" || strings.HasPrefix(name, ".") && p != dir {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		pkg, _ := filepath.Rel(dir, filepath.Dir(p))
		var pending []string
		for _, line := range strings.Split(string(b), "\n") {
			if _, after, ok := strings.Cut(line, "// REQ:"); ok && strings.HasPrefix(strings.TrimSpace(line), "//") {
				pending = append(pending, idInText.FindAllString(after, -1)...)
				continue
			}
			if m := funcLine.FindStringSubmatch(line); m != nil {
				for _, id := range pending {
					refs[id] = append(refs[id], testRef{module: module, pkg: filepath.ToSlash(pkg), name: m[1], file: filepath.ToSlash(rel)})
				}
				pending = nil
			}
		}
		return nil
	})
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// runTests uruchamia go test -json w module i zwraca wynik każdego testu najwyższego poziomu:
// "pakiet względny\x00nazwa" → pass, fail albo skip.
func runTests(root, module string, results map[string]string) (string, error) {
	cmd := exec.Command("go", "test", "-json", "-count=1", "./...")
	cmd.Dir = filepath.Join(root, module)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, runErr := cmd.Output()
	list := exec.Command("go", "list", "-m")
	list.Dir = cmd.Dir
	modPath, err := list.Output()
	if err != nil {
		return "", fmt.Errorf("%s: go list -m: %w", module, err)
	}
	prefix := strings.TrimSpace(string(modPath))
	pass, fail := 0, 0
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 1<<26)
	for sc.Scan() {
		var e struct{ Action, Package, Test string }
		if json.Unmarshal(sc.Bytes(), &e) != nil || e.Test == "" || strings.Contains(e.Test, "/") {
			continue
		}
		if e.Action != "pass" && e.Action != "fail" && e.Action != "skip" {
			continue
		}
		pkg := strings.TrimPrefix(strings.TrimPrefix(e.Package, prefix), "/")
		if pkg == "" {
			pkg = "."
		}
		results[module+"\x00"+pkg+"\x00"+e.Test] = e.Action
		if e.Action == "fail" {
			fail++
		} else if e.Action == "pass" {
			pass++
		}
	}
	summary := fmt.Sprintf("%d passed, %d failed", pass, fail)
	if runErr != nil && fail == 0 {
		return summary, fmt.Errorf("%s: go test: %v\n%s", module, runErr, stderr.String())
	}
	return summary, nil
}

func git(root string, args ...string) string {
	cmd := exec.Command("git", args...)
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

func main() {
	root := flag.String("root", ".", "repository root")
	outPath := flag.String("out", "", "file to write (default: standard output)")
	withPostgres := flag.Bool("postgres", false, "also run tools/pgtest (downloads and starts PostgreSQL)")
	withBrowser := flag.Bool("browser", false, "also run tools/e2e (starts Chrome)")
	flag.Parse()
	if err := run(*root, *outPath, *withPostgres, *withBrowser); err != nil {
		fmt.Fprintln(os.Stderr, "evidence:", err)
		os.Exit(1)
	}
}

func run(root, outPath string, withPostgres, withBrowser bool) error {
	reqs, err := readRequirements(root)
	if err != nil {
		return err
	}
	stds, err := readStandards(root)
	if err != nil {
		return err
	}
	if len(reqs) == 0 || len(stds) == 0 {
		return fmt.Errorf("no requirements or no standards map under %s", root)
	}
	refs, results := map[string][]testRef{}, map[string]string{}
	var w bytes.Buffer
	commit := git(root, "rev-parse", "--short", "HEAD")
	if git(root, "status", "--porcelain") != "" {
		commit += " with uncommitted changes"
	}
	fmt.Fprintf(&w, "# Evidence pack\n\nGenerated %s by `tools/evidence` at commit %s, %s, %s/%s.\n\n", time.Now().Format("2006-01-02 15:04"),
		commit, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	fmt.Fprintf(&w, "For every requirement and every point of a standard: the tests that check it and their result in this run.\nThe texts of the requirements are in Polish, as in `requirements/`.\n\n## Test runs\n\n| Module | Result |\n|---|---|\n")
	mods := modules(root, withPostgres, withBrowser)
	for _, m := range mods {
		if err := scanTests(root, m, refs); err != nil {
			return err
		}
		summary, err := runTests(root, m, results)
		if err != nil {
			return err
		}
		fmt.Fprintf(&w, "| `%s` | %s |\n", m, summary)
	}
	if !withPostgres {
		// odwołania z modułu, którego nie uruchamiamy, są w raporcie jako „not run”
		if err := scanTests(root, "tools/pgtest", refs); err != nil {
			return err
		}
		fmt.Fprintf(&w, "| `tools/pgtest` | not run (needs PostgreSQL; pass `-postgres`) |\n")
	}

	// verdict mówi, czy wymaganie ma test, który przeszedł, i czy żaden nie zawiódł
	verdict := func(id string) (string, bool) {
		passed, failed := 0, 0
		for _, t := range refs[id] {
			switch results[t.module+"\x00"+orDot(t.pkg)+"\x00"+t.name] {
			case "pass":
				passed++
			case "fail":
				failed++
			}
		}
		switch {
		case failed > 0:
			return "FAILED", false
		case passed > 0:
			return "passed", true
		case len(refs[id]) > 0:
			return "not run", false
		}
		return "no test", false
	}
	byID := map[string]requirement{}
	for _, r := range reqs {
		byID[r.id] = r
	}
	bad := 0

	fmt.Fprintf(&w, "\n## Requirements\n\n| Id | Status | Result | Tests | Requirement |\n|---|---|---|---|---|\n")
	sort.SliceStable(reqs, func(i, j int) bool { return reqs[i].id < reqs[j].id })
	for _, r := range reqs {
		status := "draft"
		v, ok := verdict(r.id)
		if r.accepted {
			status = "accepted"
			if !ok {
				bad++
			}
		}
		var tests []string
		for _, t := range refs[r.id] {
			tests = append(tests, fmt.Sprintf("`%s` (%s: %s)", t.name, t.file, orNotRun(results[t.module+"\x00"+orDot(t.pkg)+"\x00"+t.name])))
		}
		slices.Sort(tests)
		fmt.Fprintf(&w, "| %s | %s | %s | %s | %s |\n", r.id, status, v, strings.Join(slices.Compact(tests), "<br>"), r.text)
	}

	fmt.Fprintf(&w, "\n## Standards\n\nA point is met by requirements of the library (with their result) or assigned to the calling application\n(`CR-nnn`, `docs/caller-responsibilities.md`).\n\n| Id | Point | Met by | Result | Text |\n|---|---|---|---|---|\n")
	for _, s := range stds {
		result, own := "caller", 0
		for _, id := range s.refs {
			if strings.HasPrefix(id, "CR-") {
				continue
			}
			own++
			if _, known := byID[id]; !known {
				result = "UNKNOWN " + id
				bad++
				break
			}
			if v, ok := verdict(id); !ok {
				result = id + ": " + v
				bad++
				break
			}
			result = "passed"
		}
		_ = own
		fmt.Fprintf(&w, "| %s | %s | %s | %s | %s |\n", s.id, s.point, strings.Join(s.refs, ", "), result, s.text)
	}
	fmt.Fprintf(&w, "\n## Summary\n\n%d requirements, %d points of standards, %d without a passing test in this run.\n", len(reqs), len(stds), bad)

	if outPath == "" {
		os.Stdout.Write(w.Bytes())
	} else {
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(outPath, w.Bytes(), 0o644); err != nil {
			return err
		}
	}
	if bad > 0 {
		return fmt.Errorf("%d accepted requirements or points of standards have no passing test in this run", bad)
	}
	return nil
}

func orDot(pkg string) string {
	if pkg == "" {
		return "."
	}
	return pkg
}

func orNotRun(result string) string {
	if result == "" {
		return "not run"
	}
	return result
}
