package password_test

import (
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
