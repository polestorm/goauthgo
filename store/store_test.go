package store_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/polestorm/goauthgo/store"
)

// Błąd magazynu ma stały kod, nie powtarza danych i daje dostęp do przyczyny.
// REQ: API-005
func TestError(t *testing.T) {
	cause := errors.New("connection refused")
	for code, want := range map[store.Code]string{
		store.CodeNotFound: "store: the account does not exist [store-not-found]",
		store.CodeConflict: "store: the account does not exist [store-conflict]",
		store.CodeInvalid:  "store: the account does not exist [store-invalid]",
		store.CodeFailure:  "store: the account does not exist [store-failure]",
	} {
		if got := store.Fail(code, "the account does not exist", nil).Error(); got != want {
			t.Errorf("%s: %q", code, got)
		}
	}
	err := fmt.Errorf("login: %w", store.Fail(store.CodeFailure, "the database operation failed", cause))
	var e *store.Error
	if !errors.As(err, &e) || e.Code != store.CodeFailure || !errors.Is(err, cause) {
		t.Errorf("wrapped error: %v", err)
	}
}

// Stany konta: trzy zdefiniowane, bez stanu „usunięte” (szkic ACC-003; logika stanów w etapie 7).
func TestAccountState(t *testing.T) {
	for _, s := range []store.AccountState{store.StateActive, store.StateLocked, store.StateDisabled} {
		if !s.Valid() {
			t.Errorf("%q is not valid", s)
		}
	}
	for _, s := range []store.AccountState{"", "deleted", "Active", "removed"} {
		if s.Valid() {
			t.Errorf("%q is valid", s)
		}
	}
}

func ExampleError() {
	err := store.Fail(store.CodeConflict, "the login is taken", nil)
	var e *store.Error
	if errors.As(err, &e) && e.Code == store.CodeConflict {
		fmt.Println("choose another login")
	}
	// Output:
	// choose another login
}
