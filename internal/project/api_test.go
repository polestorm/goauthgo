package project

import (
	"flag"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/polestorm/goauthgo/internal/testkit"
)

var update = flag.Bool("update", false, "rewrite the API snapshots api/*.txt")

const modulePath = "github.com/polestorm/goauthgo"

// publicPackages to pakiety biblioteki z publicznym API; każdy ma wzorzec api/<pakiet>.txt. Nowy pakiet dopisuje
// się tutaj w etapie, który go tworzy (docs/design.md, docs/roadmap.md).
var publicPackages = []string{
	"csrf", "event", "flow", "httpauth", "memstore", "password", "session", "sqlstore", "store", "storetest", "throttle", "totp",
}

// libraryPackages to wszystkie pakiety biblioteki (bez narzędzi testów i bez cmd/): ich importy pilnuje
// TestNoIOImports.
var libraryPackages = []string{
	"csrf", "event", "flow", "httpauth", "internal/argon2", "internal/blake2b", "memstore", "password", "session", "sqlstore",
	"store", "storetest", "throttle", "totp",
}

// moduleImports mówi, które pakiety modułu wolno importować każdemu pakietowi biblioteki: zależności idą tylko
// w dół (docs/design.md), a flow jest jedynym pakietem, który łączy pozostałe.
var moduleImports = map[string][]string{
	"internal/argon2": {"internal/blake2b"},
	"password":        {"internal/argon2"},
	"memstore":        {"store"},
	"sqlstore":        {"store"},
	"storetest":       {"store"},
	"session":         {"store"},
	"httpauth":        {"csrf", "session"},
	"throttle":        {"store"},
	"flow":            {"event", "password", "session", "store", "throttle", "totp"},
}

// packageImports to wyjątki od allowedImports dla pojedynczych pakietów: sqlstore dostaje od aplikacji otwarte
// połączenie i sam żadnego nie otwiera (ADR 0005 pkt 1), a storetest jest zestawem testów dla implementacji
// magazynu.
var packageImports = map[string][]string{
	"sqlstore":  {"database/sql"},
	"storetest": {"testing"},
}

// httpPackages to pakiety, którym wolno importować net/http, bo obsługują żądania (SAFE-001): pośrednik, ochrona
// przed CSRF i ciasteczka sesji. Żaden inny pakiet biblioteki nie widzi net/http.
var httpPackages = []string{"httpauth", "csrf", "session", "flow"}

// allowedImports to pakiety biblioteki standardowej, które wolno importować kodowi biblioteki: żaden nie daje
// dostępu do sieci ani systemu plików. Nowy pakiet na liście wymaga decyzji (.claude/CLAUDE.md, „Zasady własne”).
// Nie ma tu fmt ani log (wciągają os), os, net, syscall, unsafe, math/rand. net/http: patrz httpPackages.
var allowedImports = map[string]bool{
	"bytes": true, "context": true, "crypto/hmac": true, "crypto/rand": true, "crypto/sha1": true,
	"crypto/sha256": true, "crypto/sha512": true, "crypto/subtle": true, "encoding/base32": true, "encoding/base64": true,
	"embed":           true, // dane wkompilowane w binarkę, bez czytania plików w czasie działania
	"encoding/binary": true, "encoding/hex": true, "errors": true, "hash": true, "math/bits": true, "net/url": true,
	"runtime": true, "slices": true, "strconv": true, "strings": true, "sync": true, "time": true, "unicode": true,
	"unicode/utf8": true,
}

// goDirSkip to katalogi, w których nie szukamy pakietów biblioteki ani plików repozytorium do sprawdzenia.
func goDirSkip(p string, d os.DirEntry) bool {
	return p == "tools" || p == "adapters" || p == "testdata" || p == "out" || p == "ref" || strings.HasPrefix(d.Name(), ".") && p != "."
}

// requirementDocs zwraca pliki wymagań poza README i mapą norm.
func requirementDocs(t *testing.T) []string {
	docs, err := filepath.Glob("requirements/*.md")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, d := range docs {
		if b := filepath.Base(d); b != "README.md" && b != "standards.md" {
			out = append(out, d)
		}
	}
	return out
}

func readFile(t *testing.T, path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestAPISnapshot mierzy kryterium K4: publiczne API każdego pakietu jest równe wzorcowi api/<pakiet>.txt.
// Zmiana API wymaga `go test ./internal/project -run TestAPISnapshot -update`, przeglądu różnicy i wpisu w ADR
// albo docs/CHANGELOG.md.
// REQ: API-004
func TestAPISnapshot(t *testing.T) {
	for _, pkg := range publicPackages {
		got, err := testkit.APISnapshot(pkg, modulePath+"/"+pkg)
		if err != nil {
			t.Fatal(err)
		}
		golden := filepath.Join("api", pkg+".txt")
		if *update {
			if err := os.MkdirAll("api", 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(golden)
		if err != nil {
			t.Errorf("%s: %v (run with -update)", pkg, err)
			continue
		}
		if got != strings.ReplaceAll(string(want), "\r\n", "\n") {
			t.Errorf("public API of %s differs from %s; if the change is intended, run with -update and record it", pkg, golden)
		}
	}
}

// TestNoDependencies: moduł główny nie ma sekcji require ani replace (CGO_ENABLED=0 sprawdza CI).
// REQ: API-002
func TestNoDependencies(t *testing.T) {
	for _, line := range strings.Split(readFile(t, "go.mod"), "\n") {
		if f := strings.Fields(line); len(f) > 0 && (f[0] == "require" || f[0] == "replace") {
			t.Errorf("go.mod: %q; the library module has no dependencies", line)
		}
	}
}

// TestNoIOImports mierzy część kryterium K6: pakiety biblioteki importują tylko pakiety z listy allowedImports
// i własne pakiety modułu. Pliki testów nie są sprawdzane: tam biblioteka standardowa bywa wyrocznią. Lista
// pakietów biblioteki musi być pełna: każdy katalog z kodem Go poza cmd/, narzędziami i pakietami testów jest na
// niej, więc nowy pakiet nie ominie sprawdzenia. Importy własnych pakietów modułu ogranicza moduleImports.
// REQ: SAFE-001 API-007
func TestNoIOImports(t *testing.T) {
	checked := 0
	for _, pkg := range libraryPackages {
		files, _ := filepath.Glob(filepath.Join(pkg, "*.go"))
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			parsed, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			checked++
			for _, imp := range parsed.Imports {
				path, _ := strconv.Unquote(imp.Path.Value)
				if own, ok := strings.CutPrefix(path, modulePath+"/"); ok {
					if !slices.Contains(moduleImports[pkg], own) {
						t.Errorf("%s imports %s, which package %s may not import (moduleImports)", f, path, pkg)
					}
				} else if !allowedImports[path] && !(path == "net/http" && slices.Contains(httpPackages, pkg)) &&
					!slices.Contains(packageImports[pkg], path) {
					t.Errorf("%s imports %s, which library code may not import", f, path)
				}
			}
		}
		if len(files) == 0 {
			t.Errorf("package %s in libraryPackages has no Go files", pkg)
		}
	}
	known := map[string]bool{"internal/testkit": true, "internal/project": true, "internal/attack": true}
	for _, p := range libraryPackages {
		known[p] = true
	}
	filepath.WalkDir(".", func(p string, d os.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		if goDirSkip(p, d) || p == "cmd" {
			return filepath.SkipDir
		}
		if files, _ := filepath.Glob(filepath.Join(p, "*.go")); len(files) > 0 && !known[filepath.ToSlash(p)] {
			t.Errorf("package %s is not in libraryPackages", p)
		}
		return nil
	})
	t.Logf("%d library files in %d packages checked", checked, len(libraryPackages))
}

// TestErrorCatalog: każdy kod błędu z kodu źródłowego jest w docs/errors.md i odwrotnie, a każda stała kodu jest
// użyta (albo jej wartość jest oczekiwana) w co najmniej jednym teście swojego pakietu. Wiersz katalogu: | `kod` | `pakiet.Stała` | znaczenie |.
// REQ: API-005
func TestErrorCatalog(t *testing.T) {
	constRe := regexp.MustCompile(`(?m)^\s*(Code\w+)\s+Code\s*=\s*"([a-z0-9-]+)"`)
	rowRe := regexp.MustCompile("(?m)^\\| `([a-z0-9-]+)` \\| `(\\w+)\\.(Code\\w+)` \\|")
	inCode := map[string]string{} // pakiet.kod → stała
	for _, pkg := range publicPackages {
		files, _ := filepath.Glob(filepath.Join(pkg, "*.go"))
		tests := ""
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				tests += readFile(t, f)
			}
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			for _, m := range constRe.FindAllStringSubmatch(readFile(t, f), -1) {
				name, code := m[1], m[2]
				if _, dup := inCode[pkg+"."+code]; dup {
					t.Errorf("%s: code %s is defined twice", pkg, code)
				}
				inCode[pkg+"."+code] = name
				// test wywołuje kod, gdy wymienia jego stałą albo jego wartość jako oczekiwany wynik
				if !regexp.MustCompile(`\b`+name+`\b`).MatchString(tests) && !strings.Contains(tests, `"`+code+`"`) {
					t.Errorf("no test of %s raises %s (%s)", pkg, code, name)
				}
			}
		}
	}
	inDoc := map[string]bool{}
	for _, m := range rowRe.FindAllStringSubmatch(readFile(t, "docs/errors.md"), -1) {
		key := m[2] + "." + m[1]
		if inDoc[key] {
			t.Errorf("docs/errors.md lists %s twice", key)
		}
		inDoc[key] = true
		if inCode[key] != "" && inCode[key] != m[3] {
			t.Errorf("docs/errors.md gives %s the constant %s, the code has %s", key, m[3], inCode[key])
		}
	}
	var problems []string
	for c := range inCode {
		if !inDoc[c] {
			problems = append(problems, "missing from docs/errors.md: "+c)
		}
	}
	for c := range inDoc {
		if inCode[c] == "" {
			problems = append(problems, "in docs/errors.md, not in the code: "+c)
		}
	}
	sort.Strings(problems)
	for _, p := range problems {
		t.Error(p)
	}
	if len(inCode) == 0 && len(publicPackages) > 0 {
		t.Error("no error codes found")
	}
	t.Logf("%d error codes", len(inCode))
}

// TestExportedDocumented: każdy eksportowany identyfikator pakietu publicznego ma komentarz dokumentacyjny,
// a pakiet ma przykład Example* (sprawdzany przez go test).
// REQ: API-006
func TestExportedDocumented(t *testing.T) {
	for _, pkg := range publicPackages {
		fset := token.NewFileSet()
		pkgs, err := parser.ParseDir(fset, pkg, nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		examples := 0
		for _, p := range pkgs {
			for name, f := range p.Files {
				if strings.HasSuffix(name, "_test.go") {
					examples += strings.Count(readFile(t, name), "\nfunc Example")
					continue
				}
				for _, msg := range undocumented(f) {
					t.Errorf("%s: %s has no doc comment", name, msg)
				}
			}
		}
		if examples == 0 {
			t.Errorf("package %s has no Example", pkg)
		}
	}
}

// TestNoPrivatePaths: pliki repozytorium nie zawierają ścieżek katalogów domowych, czyli śladu maszyny, na której
// powstały (dane prywatne nie trafiają do repozytorium). Pobrane dane i katalogi robocze są poza repozytorium.
// REQ: SAFE-007
func TestNoPrivatePaths(t *testing.T) {
	home := regexp.MustCompile(`/(Users|home)/[A-Za-z][A-Za-z0-9._-]+/|[A-Z]:\\Users\\[A-Za-z]`)
	allowed := regexp.MustCompile(`/home/runner/|/Users/runner/|/home/user/|/Users/me/`)
	checked := 0
	filepath.WalkDir(".", func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p == "out" || p == "ref" || p == filepath.Join("testdata", "fetched") || strings.HasPrefix(d.Name(), ".") && p != "." {
				return filepath.SkipDir
			}
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		checked++
		for _, m := range home.FindAll(b, -1) {
			if !allowed.Match(m) {
				t.Errorf("%s holds a home directory path: %s", p, m)
			}
		}
		return nil
	})
	if checked < 20 {
		t.Errorf("only %d files checked", checked)
	}
}
