package memstore_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/polestorm/goauthgo/memstore"
	"github.com/polestorm/goauthgo/store"
	"github.com/polestorm/goauthgo/storetest"
)

// Magazyn w pamięci przechodzi wspólne testy zgodności (ADR 0005 pkt 2); nowy magazyn jest pusty.
// REQ: STO-001 ACC-007
func TestConformance(t *testing.T) {
	storetest.Run(t, func(*testing.T) store.Store { return memstore.New() })
}

func Example() {
	s := memstore.New()
	ctx := context.Background()
	err := s.CreateAccount(ctx, store.Account{
		ID: "7d3f9c", Login: "jan.kowalski@example.org", State: store.StateActive, CreatedAt: time.Now(),
	})
	fmt.Println(err)

	a, err := s.AccountByLogin(ctx, "jan.kowalski@example.org")
	fmt.Println(a.ID, err)
	// Output:
	// <nil>
	// 7d3f9c <nil>
}
