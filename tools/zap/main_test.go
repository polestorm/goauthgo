package main

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Wpis archiwum, który próbuje wyjść z katalogu docelowego, jest odrzucany.
func TestArchiveStaysInside(t *testing.T) {
	dest := t.TempDir()
	for _, name := range []string{"../x", "a/../../x", "/etc/x"} {
		if _, err := inside(dest, name); err == nil {
			t.Errorf("%q was accepted", name)
		}
	}
	if p, err := inside(dest, "a/b.txt"); err != nil || p != filepath.Join(dest, "a", "b.txt") {
		t.Errorf("a/b.txt: %s, %v", p, err)
	}
	archive := filepath.Join(t.TempDir(), "evil.zip")
	f, _ := os.Create(archive)
	z := zip.NewWriter(f)
	w, _ := z.Create("../escaped.txt")
	w.Write([]byte("x"))
	z.Close()
	f.Close()
	if err := unzip(archive, dest); err == nil {
		t.Error("an archive with an entry outside the destination was unpacked")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dest), "escaped.txt")); err == nil {
		t.Error("the entry was written outside the destination")
	}
}

// Plik o złej sumie nie zostaje w katalogu roboczym.
func TestFetchChecksSum(t *testing.T) {
	dir := t.TempDir()
	good := source{name: "f.txt", sha256: "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881", size: 1} // "x"
	os.WriteFile(filepath.Join(dir, "f.txt"), []byte("x"), 0o644)
	if p, err := fetch(good, dir); err != nil || p != filepath.Join(dir, "f.txt") {
		t.Errorf("a file already there with the right sum: %s, %v", p, err)
	}
	for key, s := range jreSources {
		if len(s.sha256) != 64 || !strings.HasPrefix(s.url, "https://github.com/adoptium/") || s.size == 0 {
			t.Errorf("%s: incomplete source %+v", key, s)
		}
	}
	if len(zapSource.sha256) != 64 || !strings.Contains(zapSource.url, zapVersion) {
		t.Errorf("incomplete ZAP source %+v", zapSource)
	}
}

// Plan zawiera oba konteksty, wyłącza z zalogowanego przebiegu formularze z hasłem i cytuje hasło bezpiecznie.
func TestPlan(t *testing.T) {
	plan := planFor("https://127.0.0.1:8443", `pa"ss: {word}`, "/tmp/reports", 7)
	for _, want := range []string{
		`- name: signed-in`, `- name: visitor`, `"https://127\\.0\\.0\\.1:8443/account/password"`, `"https://127\\.0\\.0\\.1:8443/reset.*"`,
		`password: "pa\"ss: {word}"`, `maxScanDurationInMins: 7`, `template: traditional-json`, `loginRequestBody: "login={%username%}&password={%password%}"`,
	} {
		if !strings.Contains(plan, want) {
			t.Errorf("the plan lacks %s", want)
		}
	}
}

// Podsumowanie liczy rodzaje ostrzeżeń według ryzyka; wysokie albo średnie daje wynik negatywny.
func TestSummarize(t *testing.T) {
	report := `{"@version":"2.17.1","site":[{"alerts":[
	 {"alert":"Missing header","riskcode":"1","riskdesc":"Low (Medium)","pluginid":"10035","count":"2","instances":[{"uri":"https://h/a?x=1","method":"GET"}]},
	 {"alert":"Injection","riskcode":"3","riskdesc":"High (Medium)","pluginid":"40018","count":"1","instances":[{"uri":"https://h/login","method":"POST"}]}]}]}`
	text, bad, err := summarize([]byte(report), t.TempDir(), "https://h", time.Minute, 10, 5, 99, map[string]int{"login-failed": 3})
	if err != nil || bad != 1 {
		t.Fatalf("bad %d, %v", bad, err)
	}
	for _, want := range []string{"High 1, Medium 0, Low 1", "result: FAILED", "POST /login", "GET /a?…", "5 rule runs, 99 requests", "login-failed 3"} {
		if !strings.Contains(text, want) {
			t.Errorf("the summary lacks %q:\n%s", want, text)
		}
	}
	if strings.Index(text, "Injection") > strings.Index(text, "Missing header") {
		t.Error("the alerts are not ordered by risk")
	}
	clean := `{"@version":"2.17.1","site":[{"alerts":[]}]}`
	if text, bad, _ := summarize([]byte(clean), t.TempDir(), "https://h", time.Minute, 10, 1, 1, nil); bad != 0 || !strings.Contains(text, "no alert of high or medium risk") {
		t.Errorf("a clean report: %d\n%s", bad, text)
	}
	if _, _, err := summarize([]byte("not json"), t.TempDir(), "", 0, 0, 0, 0, nil); err == nil {
		t.Error("a broken report was accepted")
	}
}
