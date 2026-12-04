package storetest_test

import (
	"testing"

	"github.com/polestorm/goauthgo/memstore"
	"github.com/polestorm/goauthgo/store"
	"github.com/polestorm/goauthgo/storetest"
)

// The test of a store: every subtest gets a new, empty store.
func ExampleRun() {
	var t *testing.T // in a real test: the argument of func TestStore(t *testing.T)
	if t != nil {
		storetest.Run(t, func(*testing.T) store.Store { return memstore.New() })
	}
}
