package password

import (
	"sort"
	"strings"
	"testing"
	"unicode/utf8"
)

// Długość liczona w punktach kodowych: 15 dla hasła jako jedynego składnika, 8 przy drugim składniku;
// konfiguracja może te wartości tylko podnieść (NIST SP 800-63B-4 pkt 3.1.1.2, ASVS V6.2.1).
// REQ: PWD-005
func TestPolicyMinLength(t *testing.T) {
	single, multi := Subject{}, Subject{MultiFactor: true}
	for _, c := range []struct {
		policy   Policy
		password string
		subject  Subject
		want     Code
	}{
		{Policy{}, strings.Repeat("k", 14), single, CodeTooShort},
		{Policy{}, strings.Repeat("k", 15) + "q", single, ""},
		{Policy{}, "kq" + strings.Repeat("k", 13), single, ""},
		{Policy{}, strings.Repeat("ż", 14), single, CodeTooShort}, // 28 bajtów, 14 znaków
		{Policy{}, "żq" + strings.Repeat("ż", 13), single, ""},
		{Policy{}, "kqvwxyz", multi, CodeTooShort},
		{Policy{}, "kqvwxyzj", multi, ""},
		{Policy{}, "żółwżółw", multi, ""},
		{Policy{MinLength: 20}, "kq" + strings.Repeat("k", 17), single, CodeTooShort},
		{Policy{MinLength: 20}, "kq" + strings.Repeat("k", 18), single, ""},
		{Policy{MinLength: 20}, "kqvwxyzj", multi, ""},
		{Policy{MinLengthMultiFactor: 10}, "kqvwxyzjk", multi, CodeTooShort},
		{Policy{MinLength: 3, MinLengthMultiFactor: 1}, "kqvwxyz", multi, CodeTooShort}, // nie da się obniżyć
		{Policy{MinLength: 3, MinLengthMultiFactor: 1}, "kq" + strings.Repeat("k", 12), single, CodeTooShort},
	} {
		if got := codeOf(c.policy.Check(c.password, c.subject)); got != c.want {
			t.Errorf("%+v %q %+v: got %q, want %q", c.policy, c.password, c.subject, got, c.want)
		}
	}
}

// Hasła do 64 znaków (i dłuższe, do 1024 bajtów) są przyjmowane i weryfikowane w całości; ustawienie dłuższego
// daje błąd, a nie obcięcie (ASVS V6.2.8, V6.2.9).
// REQ: PWD-006
func TestMaxLength(t *testing.T) {
	var p Policy
	sixtyFour := "kq" + strings.Repeat("ż", 62)
	longest := "kq" + strings.Repeat("x", MaxLength-2)
	for _, pw := range []string{sixtyFour, longest} {
		if err := p.Check(pw, Subject{}); err != nil {
			t.Errorf("%d bytes: %v", len(pw), err)
		}
		h, err := Hash(pw, small)
		if err != nil {
			t.Fatal(err)
		}
		if err := Verify(pw, h); err != nil {
			t.Errorf("%d bytes: %v", len(pw), err)
		}
		// ostatni bajt się liczy: nic nie jest obcinane
		if err := Verify(pw[:len(pw)-1], h); codeOf(err) != CodeMismatch {
			t.Errorf("%d bytes without the last one: %v", len(pw), err)
		}
	}
	tooLong := longest + "x"
	if err := p.Check(tooLong, Subject{}); codeOf(err) != CodeTooLong {
		t.Errorf("Check: %v", err)
	}
	if _, err := Hash(tooLong, small); codeOf(err) != CodeTooLong {
		t.Errorf("Hash: %v", err)
	}
	// Verify nie ma granicy: hasz dłuższego hasła, zapisany przed jej wprowadzeniem, nadal się weryfikuje,
	// a hasło jest porównywane w całości
	h := (&phc{params: small, salt: make([]byte, saltLength)})
	h.digest = derive(tooLong, h, digestLength)
	if err := Verify(tooLong, h.encode()); err != nil {
		t.Errorf("Verify of an older hash of a longer password: %v", err)
	}
	if err := Verify(longest, h.encode()); codeOf(err) != CodeMismatch {
		t.Errorf("Verify of a prefix: %v", err)
	}
}

// Osadzona lista: co najmniej 3000 haseł zgodnych z najniższą długością polityki (ASVS V6.2.4), małymi literami,
// posortowana, bez powtórzeń.
// REQ: PWD-008
func TestCommonList(t *testing.T) {
	IsCommon("")
	if len(commonList) < 3000 {
		t.Fatalf("%d passwords on the list", len(commonList))
	}
	if !sort.StringsAreSorted(commonList) {
		t.Error("the list is not sorted")
	}
	for i, w := range commonList {
		if utf8.RuneCountInString(w) < MinLengthMultiFactor || w != strings.ToLower(w) || strings.ContainsAny(w, "\r\n") {
			t.Fatalf("entry %d does not fit the list", i)
		}
		if i > 0 && w == commonList[i-1] {
			t.Fatalf("entry %d is repeated", i)
		}
	}
	first, last := commonList[0], commonList[len(commonList)-1]
	for _, w := range []string{first, last, strings.ToUpper(first), strings.ToUpper(last[:1]) + last[1:]} {
		if !IsCommon(w) {
			t.Errorf("entry not found (first %v)", w == first)
		}
	}
	for _, w := range []string{"", first + "\x00", first[:len(first)-1], "kq" + first, last + "~"} {
		if IsCommon(w) {
			t.Errorf("%q found on the list", w)
		}
	}
}

// Całe hasło jest porównywane z listą haseł popularnych, ze słowami kontekstowymi i ze zbiorem haseł wyciekłych
// od wywołującego; każde odrzucenie ma kod z przyczyną (NIST pkt 3.1.1.2, ASVS V6.2.4, V6.2.11, V6.2.12).
// REQ: PWD-008
func TestPolicyBlocklist(t *testing.T) {
	IsCommon("")
	multi := Subject{MultiFactor: true, Words: []string{"jan.kowalski@example.org", ""}}
	entry := commonList[len(commonList)/2]
	breached := "kq-breached-" + entry
	p := Policy{
		Words:    []string{"Example Quality System"},
		Breached: func(pw string) bool { return pw == breached },
	}
	for _, c := range []struct {
		password string
		want     Code
	}{
		{entry, CodeCommon},
		{strings.ToUpper(entry), CodeCommon},
		{entry + "kq", ""},                        // porównanie całości, nie fragmentów
		{"example quality system", CodeContext},   // bez względu na wielkość liter
		{"Example Quality System 1", ""},          // całość, nie fragment
		{"JAN.KOWALSKI@EXAMPLE.ORG", CodeContext}, // słowo konta
		{breached, CodeBreached},
		{"kq zielony tramwaj", ""},
	} {
		if got := codeOf(p.Check(c.password, multi)); got != c.want {
			t.Errorf("%q: got %q, want %q", c.password, got, c.want)
		}
	}
	// własna lista zastępuje osadzoną; może ją też rozszerzać
	own := Policy{Common: func(pw string) bool { return pw == "kq zielony tramwaj" }}
	if got := codeOf(own.Check("kq zielony tramwaj", multi)); got != CodeCommon {
		t.Errorf("own list: %q", got)
	}
	if err := own.Check(entry, multi); err != nil {
		t.Errorf("own list replaces the embedded one: %v", err)
	}
	both := Policy{Common: func(pw string) bool { return pw == "kq zielony tramwaj" || IsCommon(pw) }}
	if got := codeOf(both.Check(entry, multi)); got != CodeCommon {
		t.Errorf("extended list: %q", got)
	}
}
