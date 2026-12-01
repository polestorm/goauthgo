package project

import (
	"encoding/csv"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// asvsFile to wykaz wymagań ASVS pobierany narzędziem tools/fetch (testdata/sources.json, zestaw „asvs”).
const asvsFile = "testdata/fetched/asvs/asvs-5.0.0-en.csv"

// asvsChapters to rozdziały ASVS objęte kryterium K1 w całości (poziomy 1 i 2): uwierzytelnianie i sesje.
var asvsChapters = []string{"V6", "V7"}

// asvsCSRF to wymagania CSRF z rozdziału V3 objęte kryterium K1: ustawienia ciasteczek i ochrona przed żądaniami
// z innej witryny. Zmiana tej listy i list poniżej to zmiana kryterium, czyli decyzja w ADR.
var asvsCSRF = []string{"V3.3.1", "V3.3.2", "V3.3.3", "V3.3.4", "V3.5.1", "V3.5.2", "V3.5.3"}

// nistSections to rozdziały NIST SP 800-63B-4 objęte kryterium K1: AAL1 i AAL2 dla składników, które biblioteka
// daje, odzyskiwanie i sesje. Rozdziały pominięte wymienia requirements/standards.md z powodem.
var nistSections = []string{
	"2.1.1", "2.1.2", "2.1.3", "2.2.1", "2.2.2", "2.2.3", "2.4.1", "2.4.2", "2.4.3", "2.4.4",
	"3.1.1.1", "3.1.1.2", "3.1.2.1", "3.1.2.2", "3.1.4.1", "3.1.4.2",
	"3.2.1", "3.2.2", "3.2.5", "3.2.7", "3.2.8", "3.2.12",
	"4.1", "4.1.2.1", "4.1.3", "4.2.1", "4.2.1.1", "4.2.1.2", "4.2.2.1", "4.2.2.2", "4.2.3", "4.3", "4.4", "4.5", "4.6",
	"5.1", "5.1.1", "5.2", "5.3",
}

// regulationPoints to punkty przepisów objęte kryterium K1.
var regulationPoints = []string{
	"Part 11 §11.300(a)", "Part 11 §11.300(b)", "Part 11 §11.300(c)", "Part 11 §11.300(d)", "Part 11 §11.300(e)",
	"Aneks 11 pkt 12.1", "Aneks 11 pkt 12.2", "Aneks 11 pkt 12.3", "Aneks 11 pkt 12.4",
}

var (
	standardRow       = regexp.MustCompile(`^\| (STD-\d{3}) \| ([^|]+) \| ([^|]+) \| ([^|]+) \|$`)
	responsibilityRow = regexp.MustCompile(`^\| (CR-\d{3}) \| ([^|]+) \| ([^|]+) \|$`)
	requirementRow    = regexp.MustCompile(`^\| ([A-Z]{2,5}-\d{3}) \|`)
	referenceID       = regexp.MustCompile(`^(?:[A-Z]{2,5}|CR)-\d{3}$`)
	pointTopic        = regexp.MustCompile(` \[[^\]]+\]$`)
)

// requiredASVS czyta z pobranego wykazu wymagania ASVS objęte K1: poziomy 1 i 2 z rozdziałów asvsChapters oraz
// listę asvsCSRF, oraz zbiór wszystkich identyfikatorów wykazu. Brak pliku jest błędem z poleceniem pobrania, a nie pominięciem: brak danych nie może wyglądać
// jak pokrycie.
func requiredASVS(t *testing.T) (required []string, known map[string]bool) {
	f, err := os.Open(asvsFile)
	if err != nil {
		t.Fatalf("%v; fetch the test data first: go -C tools/fetch run . -root ../..", err)
	}
	defer f.Close()
	records, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	col := map[string]int{}
	for i, name := range records[0] {
		col[strings.TrimPrefix(name, "\xef\xbb\xbf")] = i
	}
	for _, name := range []string{"chapter_id", "req_id", "L"} {
		if _, ok := col[name]; !ok {
			t.Fatalf("%s: no column %q", asvsFile, name)
		}
	}
	level := map[string]string{}
	known = map[string]bool{}
	var out []string
	for _, rec := range records[1:] {
		id, l := rec[col["req_id"]], rec[col["L"]]
		level[id] = l
		known["ASVS "+id] = true
		for _, ch := range asvsChapters {
			if rec[col["chapter_id"]] == ch && (l == "1" || l == "2") {
				out = append(out, "ASVS "+id)
			}
		}
	}
	for _, id := range asvsCSRF {
		if l := level[id]; l != "1" && l != "2" {
			t.Errorf("%s: %s is not a level 1 or 2 requirement (level %q)", asvsFile, id, l)
		}
		out = append(out, "ASVS "+id)
	}
	if len(out) < 50 {
		t.Fatalf("%s: only %d requirements in scope", asvsFile, len(out))
	}
	return out, known
}

// TestStandardsCoverage mierzy kryterium K1: każdy punkt norm objęty kryterium (ASVS z pobranego wykazu, rozdziały
// NIST SP 800-63B-4, Part 11 §11.300, Aneks 11 pkt 12) ma wiersz w requirements/standards.md; żaden punkt nie ma
// dwóch wierszy (rozdział NIST wolno podzielić na wiersze z tematem w nawiasach kwadratowych); każdy wiersz ASVS
// wskazuje wymaganie, które istnieje w pobranym wykazie; każdy wiersz wskazuje co najmniej jedno istniejące
// wymaganie albo obowiązek wywołującego CR-nnn; każdy wskazany CR jest opisany w docs/caller-responsibilities.md,
// a każdy opisany jest wskazany. Gdy mapa ma „Status: przyjęte”, każde wskazane wymaganie musi być przyjęte, czyli
// mieć test (TestRequirementsCovered).
// REQ: API-003
func TestStandardsCoverage(t *testing.T) {
	lines := func(path string) []string {
		return strings.Split(strings.ReplaceAll(readFile(t, path), "\r\n", "\n"), "\n")
	}

	accepted := map[string]bool{} // wymaganie → czy przyjęte
	for _, doc := range requirementDocs(t) {
		status := ""
		for _, line := range lines(doc) {
			if s, ok := strings.CutPrefix(line, "Status: "); ok {
				status = strings.TrimSpace(s)
				continue
			}
			if m := requirementRow.FindStringSubmatch(line); m != nil {
				accepted[m[1]] = status == "przyjęte"
			}
		}
	}

	responsibilities := map[string]bool{} // CR → czy wskazany przez jakiś wiersz mapy
	for _, line := range lines("docs/caller-responsibilities.md") {
		if m := responsibilityRow.FindStringSubmatch(line); m != nil {
			if _, dup := responsibilities[m[1]]; dup {
				t.Errorf("docs/caller-responsibilities.md defines %s twice", m[1])
			}
			responsibilities[m[1]] = false
		}
	}
	if len(responsibilities) == 0 {
		t.Fatal("no CR rows in docs/caller-responsibilities.md")
	}

	required, knownASVS := requiredASVS(t)
	for _, s := range nistSections {
		required = append(required, "NIST 63B §"+s)
	}
	required = append(required, regulationPoints...)

	mapAccepted, statusSeen := false, false
	rows := map[string]string{}   // pełny punkt (z tematem) → STD
	covered := map[string]int{}   // punkt bez tematu → liczba wierszy
	untopical := map[string]int{} // punkt bez tematu → liczba wierszy bez tematu
	ids := map[string]bool{}
	withRequirement, callerOnly := 0, 0
	for _, line := range lines("requirements/standards.md") {
		if s, ok := strings.CutPrefix(line, "Status: "); ok {
			statusSeen = true
			switch strings.TrimSpace(s) {
			case "przyjęte":
				mapAccepted = true
			case "szkic":
				mapAccepted = false
			default:
				t.Errorf("requirements/standards.md: unknown status %q", s)
			}
			continue
		}
		if !strings.HasPrefix(line, "| STD-") {
			continue
		}
		m := standardRow.FindStringSubmatch(line)
		if m == nil {
			t.Errorf("requirements/standards.md: malformed row %q", line)
			continue
		}
		id, point, refs := m[1], strings.TrimSpace(m[2]), strings.TrimSpace(m[4])
		if ids[id] {
			t.Errorf("%s is defined twice", id)
		}
		ids[id] = true
		if other, dup := rows[point]; dup {
			t.Errorf("%s and %s both cover %q", other, id, point)
		}
		rows[point] = id
		base := pointTopic.ReplaceAllString(point, "")
		covered[base]++
		if base == point {
			untopical[base]++
		} else if !strings.HasPrefix(point, "NIST 63B §") {
			t.Errorf("%s: only a NIST section may be split by topic, got %q", id, point)
		}
		if strings.HasPrefix(base, "ASVS ") && !knownASVS[base] {
			t.Errorf("%s: %s is not in %s", id, base, asvsFile)
		}
		hasRequirement := false
		for _, ref := range strings.Split(refs, ",") {
			ref = strings.TrimSpace(ref)
			switch {
			case !referenceID.MatchString(ref):
				t.Errorf("%s (%s): %q is not a requirement or CR identifier", id, point, ref)
			case strings.HasPrefix(ref, "CR-"):
				if _, ok := responsibilities[ref]; !ok {
					t.Errorf("%s (%s): %s is not in docs/caller-responsibilities.md", id, point, ref)
				} else {
					responsibilities[ref] = true
				}
			default:
				isAccepted, ok := accepted[ref]
				if !ok {
					t.Errorf("%s (%s): unknown requirement %s", id, point, ref)
				} else if mapAccepted && !isAccepted {
					t.Errorf("%s (%s): the map is accepted, requirement %s is still a draft", id, point, ref)
				}
				hasRequirement = true
			}
		}
		if hasRequirement {
			withRequirement++
		} else {
			callerOnly++
		}
	}
	if !statusSeen {
		t.Error("requirements/standards.md has no Status line")
	}

	for _, p := range required {
		if covered[p] == 0 {
			t.Errorf("no row in requirements/standards.md for %s", p)
		}
	}
	for base, n := range covered {
		// punkt ma jeden wiersz albo same wiersze z tematem
		if n > 1 && untopical[base] > 0 {
			t.Errorf("%s has %d rows, and %d of them without a topic", base, n, untopical[base])
		}
	}
	var unused []string
	for cr, used := range responsibilities {
		if !used {
			unused = append(unused, cr)
		}
	}
	sort.Strings(unused)
	for _, cr := range unused {
		t.Errorf("%s is in docs/caller-responsibilities.md, no row of the map refers to it", cr)
	}
	state := "draft"
	if mapAccepted {
		state = "accepted"
	}
	t.Logf("standards map (%s): %d rows for %d points, %d points required by K1; %d rows with a library requirement, %d assigned to the caller only; %d caller responsibilities",
		state, len(rows), len(covered), len(required), withRequirement, callerOnly, len(responsibilities))
}
