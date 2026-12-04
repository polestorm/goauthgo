package session_test

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"time"

	"github.com/polestorm/goauthgo/memstore"
	"github.com/polestorm/goauthgo/session"
	"github.com/polestorm/goauthgo/store"
)

func Example() {
	ctx := context.Background()
	accounts := memstore.New() // sqlstore.New(db) in production
	accounts.CreateAccount(ctx, store.Account{ID: "7d3f9c", Login: "jan.kowalski@example.org", State: store.StateActive, CreatedAt: time.Now()})

	sessions, err := session.New(session.Config{Store: accounts, IdleTimeout: 15 * time.Minute})
	if err != nil {
		fmt.Println(err)
		return
	}

	// After the password has been verified: start the session; the response carries the cookie.
	w := httptest.NewRecorder()
	login := httptest.NewRequest("POST", "https://app.example.org/login", nil)
	if _, err := sessions.Start(ctx, w, login, session.Start{AccountID: "7d3f9c", Method: "password"}); err != nil {
		fmt.Println(err)
		return
	}
	cookie := w.Result().Cookies()[0]
	fmt.Println(cookie.Name, cookie.Secure, cookie.HttpOnly)

	// At every request: who is signed in?
	r := httptest.NewRequest("GET", "https://app.example.org/documents", nil)
	r.AddCookie(cookie)
	s, err := sessions.Load(ctx, r)
	fmt.Println(s.AccountID, s.Method, err)

	// At sign-out: end the session. The cookie no longer works, even if someone copied it.
	sessions.End(ctx, httptest.NewRecorder(), r)
	var e *session.Error
	if _, err := sessions.Load(ctx, r); errors.As(err, &e) {
		fmt.Println(e.Code)
	}
	// Output:
	// __Host-session true true
	// 7d3f9c password <nil>
	// session-none
}
