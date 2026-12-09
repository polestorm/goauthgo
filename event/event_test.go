package event_test

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"sort"
	"testing"
	"time"

	"github.com/polestorm/goauthgo/event"
)

// Każdy kod zdarzenia jest w docs/events.md i odwrotnie.
// REQ: EVT-001
func TestCatalog(t *testing.T) {
	src, err := os.ReadFile("event.go")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile("../docs/events.md")
	if err != nil {
		t.Fatal(err)
	}
	inCode := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^\s*(\w+)\s+Code = "([a-z0-9-]+)"`).FindAllStringSubmatch(string(src), -1) {
		inCode[m[2]] = m[1]
	}
	inDoc := map[string]string{}
	for _, m := range regexp.MustCompile("(?m)^\\| `([a-z0-9-]+)` \\| `event\\.(\\w+)` \\|").FindAllStringSubmatch(string(doc), -1) {
		inDoc[m[1]] = m[2]
	}
	if len(inCode) < 15 {
		t.Fatalf("only %d event codes found in the source", len(inCode))
	}
	var problems []string
	for code, name := range inCode {
		if inDoc[code] != name {
			problems = append(problems, "docs/events.md lacks "+code+" ("+name+")")
		}
	}
	for code := range inDoc {
		if inCode[code] == "" {
			problems = append(problems, "docs/events.md lists "+code+", which the code does not have")
		}
	}
	sort.Strings(problems)
	for _, p := range problems {
		t.Error(p)
	}
}

func Example() {
	// The application's sink writes every event to its audit trail and tells the owner when asked to.
	var sink event.Sink = func(_ context.Context, e event.Event) error {
		fmt.Printf("%s %s account=%q reason=%q\n", e.At.Format(time.RFC3339), e.Code, e.AccountID, e.Reason)
		if e.Notify {
			fmt.Println("tell", e.NotifyLogins)
		}
		return nil // an error here makes the operation fail
	}
	at := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	sink(context.Background(), event.Event{Code: event.LoginFailed, At: at, Reason: "login-failed"})
	sink(context.Background(), event.Event{Code: event.PasswordChanged, At: at, AccountID: "7d3f9c", Notify: true, NotifyLogins: []string{"jan.kowalski@example.org"}})
	// Output:
	// 2026-12-07T09:00:00Z login-failed account="" reason="login-failed"
	// 2026-12-07T09:00:00Z password-changed account="7d3f9c" reason=""
	// tell [jan.kowalski@example.org]
}
