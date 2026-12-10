package main

import (
	"testing"

	"github.com/polestorm/goauthgo/password"
)

// Żądanie z ważną sesją, bez czasu magazynu, mieści się w granicy K7.
// REQ: SES-013
func TestSessionBudget(t *testing.T) {
	get, post, err := sessionBench()
	if err != nil {
		t.Fatal(err)
	}
	if get >= sessionBudget || post >= sessionBudget {
		t.Errorf("GET %s, POST %s; the limit is %s", get, post, sessionBudget)
	}
	t.Logf("GET %s, POST %s", get, post)
}

func TestMeasure(t *testing.T) {
	times, alloc := measure(password.Params{Memory: 64, Time: 1, Parallelism: 1}, 3)
	if len(times) != 3 || times[0] <= 0 || alloc == 0 {
		t.Errorf("times %v, alloc %d", times, alloc)
	}
}
