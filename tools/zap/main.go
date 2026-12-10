// Command zap skanuje aplikację demonstracyjną programem OWASP ZAP jako czarną skrzynkę (druga połowa kryterium
// K3, ADR 0001). Pobiera przypięte wydanie ZAP i środowisko Javy do katalogu roboczego (sumy SHA-256 w fetch.go),
// buduje i uruchamia cmd/demo po HTTPS z certyfikatem wystawionym na tę okazję, puszcza plan skanu i czyta raport.
// Kończy się kodem 1, gdy ZAP zgłosił ostrzeżenie o ryzyku wysokim albo średnim.
//
//	go -C tools/zap run . -root ../.. -summary ../../docs/results/zap-<data>.txt
//
// Skan ma dwa przebiegi. Pierwszy, zalogowany, obejmuje strony konta bez formularzy, które sprawdzają hasło
// (logowanie, potwierdzenie tożsamości, zmiana hasła, reset): aktywny skaner wysyła do nich setki błędnych haseł,
// a wtedy biblioteka zgodnie z przeznaczeniem kończy sesję i blokuje konto, więc skan traci dostęp. Drugi,
// niezalogowany, obejmuje wszystko, co widzi gość, razem z logowaniem i resetem.
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

const demoLogin = "demo@example.org"

// credentialPaths to formularze sprawdzające hasło albo kod; zalogowany przebieg ich nie dotyka (patrz opis wyżej).
var credentialPaths = []string{"/login", "/logout", "/account/reauth", "/sign", "/account/password", "/account/totp/confirm", "/reset.*"}

func main() {
	root := flag.String("root", "../..", "repository root")
	out := flag.String("out", "", "working directory for downloads and reports (default: <root>/out/zap)")
	summary := flag.String("summary", "", "file to write the summary to (default: standard output only)")
	minutes := flag.Int("minutes", 10, "longest time of each active scan, in minutes")
	flag.Parse()
	if *out == "" {
		*out = filepath.Join(*root, "out", "zap")
	}
	bad, err := run(*root, *out, *summary, *minutes)
	if err != nil {
		fmt.Fprintln(os.Stderr, "zap:", err)
		os.Exit(2)
	}
	if bad > 0 {
		os.Exit(1)
	}
}

func run(root, out, summaryPath string, minutes int) (int, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return 0, err
	}
	if out, err = filepath.Abs(out); err != nil {
		return 0, err
	}
	java, jar, err := install(out)
	if err != nil {
		return 0, err
	}
	work := filepath.Join(out, "run")
	os.RemoveAll(work)
	if err := os.MkdirAll(work, 0o755); err != nil {
		return 0, err
	}
	base, password, events, stop, err := startDemo(root, work)
	if err != nil {
		return 0, err
	}
	defer stop()
	homeLog := filepath.Join(out, "home", "zap.log")
	os.Remove(homeLog) // z poprzedniego przebiegu

	plan := filepath.Join(work, "plan.yaml")
	if err := os.WriteFile(plan, []byte(planFor(base, password, work, minutes)), 0o600); err != nil {
		return 0, err
	}
	cmd := exec.Command(java, "-Xmx2g", "-jar", jar, "-cmd", "-silent", "-dir", filepath.Join(out, "home"), "-autorun", plan)
	cmd.Dir = filepath.Dir(jar)
	logFile, err := os.Create(filepath.Join(work, "zap.log"))
	if err != nil {
		return 0, err
	}
	defer logFile.Close()
	cmd.Stdout, cmd.Stderr = io.MultiWriter(logFile, progress{}), logFile
	started := time.Now()
	runErr := cmd.Run()
	report, err := os.ReadFile(filepath.Join(work, "zap-report.json"))
	if err != nil {
		return 0, fmt.Errorf("ZAP wrote no report (%v, %v); see %s", runErr, err, logFile.Name())
	}
	stop()
	rules, requests := activeScanWork(homeLog)
	text, bad, err := summarize(report, root, base, time.Since(started), minutes, rules, requests, events())
	if err != nil {
		return 0, err
	}
	fmt.Print(text)
	if summaryPath != "" {
		if err := os.WriteFile(summaryPath, []byte(text), 0o644); err != nil {
			return 0, err
		}
	}
	return bad, nil
}

// progress przepuszcza na ekran tylko wiersze postępu planu.
type progress struct{}

func (progress) Write(b []byte) (int, error) {
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "Job ") || strings.Contains(line, "Automation plan") {
			fmt.Fprintln(os.Stderr, "zap:", line)
		}
	}
	return len(b), nil
}

// startDemo buduje cmd/demo i uruchamia je po HTTPS na wolnym porcie; zwraca adres, hasło konta i funkcję
// zatrzymującą.
// events zwraca, ile razy demo zgłosiło każde zdarzenie bezpieczeństwa.
func startDemo(root, work string) (base, password string, events func() map[string]int, stop func(), err error) {
	bin := filepath.Join(work, "demo")
	build := exec.Command("go", "build", "-o", bin, "./cmd/demo")
	build.Dir = root
	if b, err := build.CombinedOutput(); err != nil {
		return "", "", nil, nil, fmt.Errorf("building the demo: %v\n%s", err, b)
	}
	cert, key := filepath.Join(work, "cert.pem"), filepath.Join(work, "key.pem")
	if err := selfSigned(cert, key); err != nil {
		return "", "", nil, nil, err
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", nil, nil, err
	}
	addr := l.Addr().String()
	l.Close()
	cmd := exec.Command(bin, "-addr", addr, "-cert", cert, "-key", key, "-htmx", filepath.Join(root, "testdata", "fetched", "htmx", "htmx.min.js"))
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return "", "", nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return "", "", nil, nil, err
	}
	var once sync.Once
	done := make(chan struct{})
	stop = func() { once.Do(func() { cmd.Process.Kill(); cmd.Wait(); <-done }) }
	var mu sync.Mutex
	counts := map[string]int{}
	events = func() map[string]int {
		mu.Lock()
		defer mu.Unlock()
		out := map[string]int{}
		for k, v := range counts {
			out[k] = v
		}
		return out
	}
	found := make(chan string, 1)
	go func() {
		defer close(done)
		// dziennik demo zawiera hasło konta i odnośniki resetu, więc nie jest nigdzie zapisywany
		re, ev := regexp.MustCompile(`with the password (\S+)`), regexp.MustCompile(` event (\S+) `)
		sc := bufio.NewScanner(stderr)
		sc.Buffer(make([]byte, 1<<16), 1<<22)
		for sc.Scan() {
			if m := ev.FindStringSubmatch(sc.Text()); m != nil {
				mu.Lock()
				counts[m[1]]++
				mu.Unlock()
			} else if m := re.FindStringSubmatch(sc.Text()); m != nil {
				select {
				case found <- m[1]:
				default:
				}
			}
		}
	}()
	select {
	case password = <-found:
	case <-time.After(15 * time.Second):
		stop()
		return "", "", nil, nil, fmt.Errorf("the demo did not start")
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			return "https://" + addr, password, events, stop, nil
		}
		if time.Now().After(deadline) {
			stop()
			return "", "", nil, nil, fmt.Errorf("the demo does not listen on %s", addr)
		}
	}
}

// selfSigned wystawia na godzinę certyfikat dla 127.0.0.1; ZAP nie sprawdza certyfikatu celu.
func selfSigned(certPath, keyPath string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "goauthgo demo under scan"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(6 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return err
	}
	return os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
}

// planFor zwraca plan ZAP Automation Framework dla aplikacji pod adresem base.
func planFor(base, password, reportDir string, minutes int) string {
	q := func(s string) string { b, _ := json.Marshal(s); return string(b) } // napis JSON jest poprawnym napisem YAML
	var exclude strings.Builder
	for _, p := range credentialPaths {
		fmt.Fprintf(&exclude, "\n        - %s", q(regexp.QuoteMeta(base)+p))
	}
	return fmt.Sprintf(`env:
  contexts:
    - name: signed-in
      urls:
        - %[1]s
      includePaths:
        - %[2]s
      excludePaths:%[3]s
      authentication:
        method: form
        parameters:
          loginPageUrl: %[4]s
          loginRequestUrl: %[4]s
          loginRequestBody: "login={%%username%%}&password={%%password%%}"
        verification:
          method: poll
          loggedInRegex: "Your account"
          pollFrequency: 60
          pollUnits: requests
          pollUrl: %[5]s
      sessionManagement:
        method: cookie
      users:
        - name: demo
          credentials:
            username: %[6]s
            password: %[7]s
    - name: visitor
      urls:
        - %[1]s
      includePaths:
        - %[2]s
  parameters:
    failOnError: true
    failOnWarning: false
    progressToStdout: true
jobs:
  - type: passiveScan-config
    parameters:
      maxAlertsPerRule: 10
      scanOnlyInScope: true
  - type: spider
    parameters:
      context: visitor
      maxDuration: 2
  - type: spider
    parameters:
      context: signed-in
      user: demo
      url: %[5]s
      maxDuration: 2
      logoutAvoidance: true
  - type: passiveScan-wait
    parameters:
      maxDuration: 5
  - type: activeScan
    parameters:
      context: signed-in
      user: demo
      maxScanDurationInMins: %[8]d
  - type: activeScan
    parameters:
      context: visitor
      maxScanDurationInMins: %[8]d
  - type: passiveScan-wait
    parameters:
      maxDuration: 5
  - type: report
    parameters:
      template: traditional-json
      reportDir: %[9]s
      reportFile: zap-report
  - type: report
    parameters:
      template: traditional-html
      reportDir: %[9]s
      reportFile: zap-report
`, q(base), q(regexp.QuoteMeta(base)+".*"), exclude.String(), q(base+"/login"), q(base+"/account"), q(demoLogin), q(password), minutes, q(reportDir))
}

// alert to jeden rodzaj ostrzeżenia z raportu ZAP.
type alert struct {
	Name      string `json:"alert"`
	RiskCode  string `json:"riskcode"`
	RiskDesc  string `json:"riskdesc"`
	PluginID  string `json:"pluginid"`
	Count     string `json:"count"`
	Instances []struct {
		URI    string `json:"uri"`
		Method string `json:"method"`
	} `json:"instances"`
}

// summarize zamienia raport JSON na tekst do repozytorium i liczy ostrzeżenia wysokie i średnie.
func summarize(report []byte, root, base string, took time.Duration, minutes, rules, requests int, events map[string]int) (string, int, error) {
	var r struct {
		Version string `json:"@version"`
		Site    []struct {
			Alerts []alert `json:"alerts"`
		} `json:"site"`
	}
	if err := json.Unmarshal(report, &r); err != nil {
		return "", 0, fmt.Errorf("the report of ZAP is not readable: %w", err)
	}
	var alerts []alert
	for _, s := range r.Site {
		alerts = append(alerts, s.Alerts...)
	}
	sort.SliceStable(alerts, func(i, j int) bool { return alerts[i].RiskCode > alerts[j].RiskCode })
	counts := map[string]int{}
	var w strings.Builder
	commit := gitOutput(root, "rev-parse", "--short", "HEAD")
	if gitOutput(root, "status", "--porcelain") != "" {
		commit += " with uncommitted changes"
	}
	fmt.Fprintf(&w, "OWASP ZAP %s scan of cmd/demo, %s, commit %s, %s/%s\n", r.Version, time.Now().Format("2006-01-02"), commit, runtime.GOOS, runtime.GOARCH)
	fmt.Fprintf(&w, "method: go -C tools/zap run . (spider and passive scan as a visitor and signed in; active scan signed in\n")
	fmt.Fprintf(&w, "without the forms that check a password, then as a visitor; at most %d minutes per active scan); took %s\n\n", minutes, took.Round(time.Second))
	fmt.Fprintf(&w, "active scan: %d rule runs, %d requests\n", rules, requests)
	var names []string
	for name := range events {
		names = append(names, name)
	}
	sort.Strings(names)
	fmt.Fprintf(&w, "security events the demo reported during the scan:")
	for _, name := range names {
		fmt.Fprintf(&w, " %s %d,", name, events[name])
	}
	fmt.Fprintf(&w, " total %d kinds\n\n", len(names))
	fmt.Fprintf(&w, "%-14s %-8s %-5s %s\n", "risk", "rule", "count", "alert")
	for _, a := range alerts {
		risk, _, _ := strings.Cut(a.RiskDesc, " ")
		counts[risk]++
		fmt.Fprintf(&w, "%-14s %-8s %-5s %s\n", risk, a.PluginID, a.Count, a.Name)
		seen := map[string]bool{}
		for _, in := range a.Instances {
			line := in.Method + " " + strings.TrimPrefix(in.URI, base)
			if path, _, ok := strings.Cut(line, "?"); ok {
				line = path + "?…"
			}
			if !seen[line] && len(seen) < 5 {
				seen[line] = true
				fmt.Fprintf(&w, "%30s%s\n", "", line)
			}
		}
	}
	bad := counts["High"] + counts["Medium"]
	fmt.Fprintf(&w, "\nalerts by risk: High %d, Medium %d, Low %d, Informational %d\n", counts["High"], counts["Medium"], counts["Low"], counts["Informational"])
	if bad == 0 {
		fmt.Fprintf(&w, "result: no alert of high or medium risk (criterion K3)\n")
	} else {
		fmt.Fprintf(&w, "result: FAILED, %d kinds of alert of high or medium risk\n", bad)
	}
	return w.String(), bad, nil
}

func gitOutput(root string, args ...string) string {
	cmd := exec.Command("git", args...)
	cmd.Dir = root
	b, err := cmd.Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(b))
}

// activeScanWork czyta z dziennika ZAP, ile reguł aktywnego skanu się wykonało i ile żądań wysłały.
func activeScanWork(logPath string) (rules, requests int) {
	b, err := os.ReadFile(logPath)
	if err != nil {
		return 0, 0
	}
	for _, m := range regexp.MustCompile(`completed host/plugin \S+ \| \w+ in \S+ with (\d+) message`).FindAllStringSubmatch(string(b), -1) {
		n := 0
		fmt.Sscan(m[1], &n)
		rules++
		requests += n
	}
	return rules, requests
}
