package password_test

import (
	"context"
	"errors"
	"fmt"

	"github.com/polestorm/goauthgo/password"
)

func Example() {
	// When the account is created or the password is changed: store the returned string.
	stored, err := password.Hash("correct horse battery staple", password.DefaultParams())
	if err != nil {
		fmt.Println(err)
		return
	}

	// At login: compare the password with the stored string.
	fmt.Println(password.Verify("correct horse battery staple", stored))

	var e *password.Error
	if err := password.Verify("Tr0ub4dor&3", stored); errors.As(err, &e) {
		fmt.Println(e.Code)
	}
	// Output:
	// <nil>
	// password-mismatch
}

func ExamplePolicy_Check() {
	policy := password.Policy{Words: []string{"Example Quality System"}}
	account := password.Subject{MultiFactor: true, Words: []string{"jan.kowalski@example.org"}}

	for _, candidate := range []string{"qwerty", "football1", "example quality system", "kind ostrich paints fences"} {
		var e *password.Error
		if err := policy.Check(candidate, account); errors.As(err, &e) {
			fmt.Println(e.Code)
		} else {
			fmt.Println("accepted")
		}
	}
	// Output:
	// password-too-short
	// password-common
	// password-context
	// accepted
}

func ExampleHasher() {
	// One Hasher for the whole application: it limits how many passwords are hashed at the same time.
	hasher, err := password.NewHasher(password.Config{MaxConcurrent: 4})
	if err != nil {
		fmt.Println(err)
		return
	}
	ctx := context.Background()

	// A hash made earlier with weaker parameters still verifies, and NeedsRehash says it should be replaced.
	old, _ := password.Hash("kind ostrich paints fences", password.Params{Memory: 19 * 1024, Time: 2, Parallelism: 1})
	if err := hasher.Verify(ctx, "kind ostrich paints fences", old); err == nil && hasher.NeedsRehash(old) {
		fresh, err := hasher.Hash(ctx, "kind ostrich paints fences")
		fmt.Println(err, hasher.NeedsRehash(fresh))
	}
	// Output:
	// <nil> false
}
