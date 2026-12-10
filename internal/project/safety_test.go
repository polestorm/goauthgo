package project

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/polestorm/goauthgo/flow"
	"github.com/polestorm/goauthgo/password"
	"github.com/polestorm/goauthgo/throttle"
)

// librarySources zwraca kod biblioteki bez plików testów: ścieżka → treść.
func librarySources(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, pkg := range libraryPackages {
		files, _ := filepath.Glob(filepath.Join(pkg, "*.go"))
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			out[f] = string(b)
		}
	}
	if len(out) < 20 {
		t.Fatalf("only %d library files found", len(out))
	}
	return out
}

// Wartość tajną z wejścia (skrót hasła, token CSRF, kod jednorazowy) biblioteka porównuje przez crypto/subtle.
// Tokeny sesji i resetu oraz kody zapasowe nie są porównywane wcale: magazyn wyszukuje ich skrót SHA-256.
// Test pilnuje, żeby w kodzie biblioteki nie pojawiło się porównanie bajtów w czasie zależnym od treści.
// REQ: SAFE-003
func TestConstantTimeComparisons(t *testing.T) {
	src := librarySources(t)
	variable := regexp.MustCompile(`\b(bytes\.Equal|bytes\.Compare|bytes\.HasPrefix|strings\.Compare|reflect\.DeepEqual)\(`)
	for f, code := range src {
		if m := variable.FindString(code); m != "" {
			t.Errorf("%s uses %s; compare secrets with crypto/subtle or look up their hash", f, m)
		}
	}
	for file, want := range map[string]string{
		"password/password.go": "subtle.ConstantTimeCompare(digest",
		"csrf/csrf.go":         "subtle.ConstantTimeCompare([]byte(got)",
		"totp/totp.go":         "subtle.ConstantTimeCompare([]byte(HOTP(",
	} {
		if !strings.Contains(src[file], want) {
			t.Errorf("%s no longer compares its secret with %s", file, want)
		}
	}
}

// Czas pochodzi z zegara podanego w konfiguracji: kod biblioteki nie woła zegara systemowego, a time.Now
// występuje tylko jako wartość domyślna pola konfiguracji.
// REQ: SAFE-006
func TestClockComesFromConfig(t *testing.T) {
	call := regexp.MustCompile(`\btime\.(Now\(\)|Since\(|Until\()`)
	value := regexp.MustCompile(`\btime\.Now\b`)
	defaults := 0
	for f, code := range librarySources(t) {
		for i, line := range strings.Split(code, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			if call.MatchString(line) {
				t.Errorf("%s:%d reads the system clock: %s", f, i+1, strings.TrimSpace(line))
			} else if value.MatchString(line) {
				defaults++
				if !regexp.MustCompile(`=\s*time\.Now\s*$`).MatchString(line) {
					t.Errorf("%s:%d uses time.Now other than as a default: %s", f, i+1, strings.TrimSpace(line))
				}
			}
		}
	}
	if defaults == 0 {
		t.Error("no default clock found; the test no longer sees the code")
	}
}

// Wartości losowe pochodzą z crypto/rand: math/rand nie jest na liście dozwolonych importów (pilnuje jej
// TestNoIOImports), a każdy pakiet, który losuje, importuje crypto/rand.
// REQ: SAFE-008
func TestRandomnessIsCryptographic(t *testing.T) {
	for path := range allowedImports {
		if strings.HasPrefix(path, "math/rand") {
			t.Errorf("%s is allowed in library code", path)
		}
	}
	for _, list := range packageImports {
		if slices.ContainsFunc(list, func(p string) bool { return strings.HasPrefix(p, "math/rand") }) {
			t.Error("math/rand is allowed for a package")
		}
	}
	users := map[string]bool{}
	for f, code := range librarySources(t) {
		if strings.Contains(code, "rand.") {
			if !strings.Contains(code, `"crypto/rand"`) {
				t.Errorf("%s uses rand without importing crypto/rand", f)
			}
			users[filepath.Dir(f)] = true
		}
	}
	for _, pkg := range []string{"password", "session", "flow", "totp"} {
		if !users[pkg] {
			t.Errorf("package %s no longer draws from crypto/rand; update the test", pkg)
		}
	}
}

// Biblioteka nie ma podpowiedzi do hasła ani pytań bezpieczeństwa: publiczne API i schemat bazy nie mają na
// nie pola (ASVS V6.4.2, NIST SP 800-63B-4 pkt 3.1.1.2).
// REQ: PWD-013
func TestNoHintsOrSecurityQuestions(t *testing.T) {
	files, _ := filepath.Glob("api/*.txt")
	files = append(files, "sqlstore/schema.go", "store/store.go")
	if len(files) < 10 {
		t.Fatalf("only %d files to check", len(files))
	}
	word := regexp.MustCompile(`[Hh]int|[Qq]uestion|[Rr]eminder|[Ss]ecret ?[Aa]nswer`)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if m := word.FindString(string(b)); m != "" {
			t.Errorf("%s mentions %q", f, m)
		}
	}
}

// Dokumentacja ograniczania prób opisuje każdy licznik biblioteki i podaje wartości domyślne z kodu (ASVS
// V6.1.1). Liczby w dokumencie są porównywane z politykami domyślnymi, a nazwy liczników z kodem flow.
// REQ: THR-007
func TestThrottlingDocumented(t *testing.T) {
	b, err := os.ReadFile("docs/throttling.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Join(strings.Fields(string(b)), " ")
	acc, addr := throttle.DefaultAccountPolicy(), throttle.DefaultAddressPolicy()
	for _, want := range []string{
		fmt.Sprintf("%d free failures, then a delay before the next attempt that starts at %d seconds and doubles up to %d hour, and a lock at %d failures",
			acc.Free, int(acc.BaseDelay.Seconds()), int(acc.MaxDelay.Hours()), acc.Limit),
		fmt.Sprintf("%d free failures, then a delay from %d seconds doubling up to %d minutes, no lock, forgotten after %d minutes",
			addr.Free, int(addr.BaseDelay.Seconds()), int(addr.MaxDelay.Minutes()), int(addr.Forget.Minutes())),
		fmt.Sprintf("default %d)", flow.DefaultReauthAttempts),
		fmt.Sprintf("%d is the greatest limit", throttle.MaxLimit),
		"## Protection against malicious lockout",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("docs/throttling.md does not say: %s", want)
		}
	}
	if acc.Limit != throttle.MaxLimit || addr.Limit != 0 {
		t.Errorf("the defaults changed (%+v, %+v); review docs/throttling.md", acc, addr)
	}
	// każdy licznik, którego używa flow, jest w dokumencie
	names := regexp.MustCompile(`"(reset-(?:request|use)-[a-z-]+)"|Factor(Password|TOTP|Backup|Reauth)\s+= "([a-z]+)"`)
	found := 0
	for f, code := range librarySources(t) {
		if filepath.Dir(f) != "flow" {
			continue
		}
		for _, m := range names.FindAllStringSubmatch(code, -1) {
			name := m[1] + m[3]
			found++
			if !strings.Contains(doc, "`"+name+"`") {
				t.Errorf("docs/throttling.md does not describe the counter %q (%s)", name, f)
			}
		}
	}
	if found < 7 {
		t.Errorf("only %d counters found in flow; the test no longer sees the code", found)
	}
}

// Parametry domyślne Argon2id to druga opcja RFC 9106, a ich pomiar jest zapisany dla dwóch architektur.
// REQ: PWD-012
func TestCalibrationRecorded(t *testing.T) {
	if p := password.DefaultParams(); p != (password.Params{Memory: 64 * 1024, Time: 3, Parallelism: 4}) {
		t.Errorf("the default parameters changed to %+v; measure again with tools/bench and update the documents", p)
	}
	files, _ := filepath.Glob("docs/results/bench-*.txt")
	if len(files) == 0 {
		t.Fatal("no result of tools/bench in docs/results")
	}
	b, _ := os.ReadFile(files[len(files)-1])
	for _, want := range []string{"the default (64 MiB, t=3, p=4)", "darwin/arm64", "linux/amd64", "request with a valid session"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("%s lacks %q", files[len(files)-1], want)
		}
	}
}
