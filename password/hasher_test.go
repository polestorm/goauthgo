package password

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// NeedsRehash rozpoznaje skrót o innych parametrach kosztu, innej długości soli albo skrótu, bez haszowania.
// REQ: PWD-004
func TestNeedsRehash(t *testing.T) {
	current := Params{Memory: 64, Time: 2, Parallelism: 2}
	h, err := Hash("kq zielony tramwaj", current)
	if err != nil {
		t.Fatal(err)
	}
	if NeedsRehash(h, current) {
		t.Error("a hash with the current parameters needs no rehash")
	}
	for _, old := range []Params{{Memory: 32, Time: 2, Parallelism: 2}, {Memory: 64, Time: 1, Parallelism: 2}, {Memory: 64, Time: 2, Parallelism: 1}, {Memory: 128, Time: 3, Parallelism: 4}} {
		oh, _ := Hash("kq zielony tramwaj", old)
		if !NeedsRehash(oh, current) {
			t.Errorf("%+v: no rehash", old)
		}
		// stary skrót nadal się weryfikuje, a nowy powstaje z bieżącymi parametrami
		if err := Verify("kq zielony tramwaj", oh); err != nil {
			t.Errorf("%+v: %v", old, err)
		}
	}
	// krótsza sól i krótszy skrót niż dzisiejsze (napis z przykładu specyfikacji PHC ma inne długości)
	short := "$argon2id$v=19$m=64,t=2,p=2$" + strings.Repeat("A", 11) + "$" + strings.Repeat("A", 43)
	if _, err := parsePHC(short); err != nil {
		t.Fatal(err)
	}
	if !NeedsRehash(short, current) {
		t.Error("a hash with an 8-byte salt needs a rehash")
	}
	shortDigest := "$argon2id$v=19$m=64,t=2,p=2$" + strings.Repeat("A", 22) + "$" + strings.Repeat("A", 16)
	if !NeedsRehash(shortDigest, current) {
		t.Error("a hash with a 12-byte digest needs a rehash")
	}
	if NeedsRehash("not a hash", current) {
		t.Error("a malformed string cannot be migrated")
	}
	// każdy hasz z korpusu gopasshashgo (t=1) wymaga przejścia na parametry domyślne
	hs, err := NewHasher(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if !hs.NeedsRehash("$argon2id$v=19$m=65536,t=1,p=4$" + strings.Repeat("A", 22) + "$" + strings.Repeat("A", 43)) {
		t.Error("a gopasshashgo hash needs a rehash to the default parameters")
	}
}

// Liczba równoległych haszowań nie przekracza limitu; żądanie ponad limit czeka najwyżej ustalony czas i dostaje
// stały kod, bez haszowania.
// REQ: PWD-011
func TestHasherLimit(t *testing.T) {
	h, err := NewHasher(Config{Params: small, MaxConcurrent: 2, MaxWait: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	stored, err := h.Hash(ctx, "kq zielony tramwaj")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Verify(ctx, "kq zielony tramwaj", stored); err != nil {
		t.Fatal(err)
	}
	if err := h.Verify(ctx, "kq zielony autobus", stored); codeOf(err) != CodeMismatch {
		t.Fatalf("wrong password: %v", err)
	}

	// oba miejsca zajęte: Hash i Verify odpowiadają „zajęty” po czasie oczekiwania
	h.slots <- struct{}{}
	h.slots <- struct{}{}
	start := time.Now()
	if _, err := h.Hash(ctx, "kq zielony tramwaj"); codeOf(err) != CodeBusy {
		t.Errorf("Hash over the limit: %v", err)
	}
	if waited := time.Since(start); waited < 20*time.Millisecond {
		t.Errorf("waited only %v", waited)
	}
	if err := h.Verify(ctx, "kq zielony tramwaj", stored); codeOf(err) != CodeBusy {
		t.Errorf("Verify over the limit: %v", err)
	}
	// napis nie do użycia jest odrzucany bez czekania na miejsce
	if err := h.Verify(ctx, "kq zielony tramwaj", "not a hash"); codeOf(err) != CodeHashMalformed {
		t.Errorf("malformed hash over the limit: %v", err)
	}
	// anulowany kontekst kończy czekanie od razu
	long, _ := NewHasher(Config{Params: small, MaxConcurrent: 1, MaxWait: time.Hour})
	long.slots <- struct{}{}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := long.Hash(cctx, "kq zielony tramwaj"); codeOf(err) != CodeBusy {
		t.Errorf("cancelled context: %v", err)
	}
	// ujemny czas: bez czekania
	none, _ := NewHasher(Config{Params: small, MaxConcurrent: 1, MaxWait: -1})
	none.slots <- struct{}{}
	if _, err := none.Hash(ctx, "kq zielony tramwaj"); codeOf(err) != CodeBusy {
		t.Errorf("no waiting: %v", err)
	}
	// zwolnione miejsce jest od razu do wzięcia, także dla czekającego
	go func() { time.Sleep(5 * time.Millisecond); <-long.slots }()
	if _, err := long.Hash(ctx, "kq zielony tramwaj"); err != nil {
		t.Errorf("after a release: %v", err)
	}
	<-h.slots
	<-h.slots

	// pod obciążeniem wszystkie żądania mieszczą się w czasie oczekiwania, a miejsc jest tyle, ile wynosi limit
	limited, _ := NewHasher(Config{Params: small, MaxConcurrent: 3, MaxWait: time.Minute})
	var peak atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := limited.Hash(ctx, "kq zielony tramwaj"); err != nil {
				t.Error(err)
			}
			if n := int32(len(limited.slots)); n > peak.Load() {
				peak.Store(n)
			}
		}()
	}
	wg.Wait()
	if len(limited.slots) != 0 || cap(limited.slots) != 3 || peak.Load() > 3 {
		t.Errorf("limit 3: %d slots still taken, capacity %d, peak %d", len(limited.slots), cap(limited.slots), peak.Load())
	}
}

// Funkcja normalizująca od wywołującego działa tak samo przy zapisie i przy weryfikacji; bez niej hasło jest
// używane w otrzymanej postaci (ADR 0004 pkt 1).
// REQ: PWD-007
func TestHasherNormalize(t *testing.T) {
	ctx := context.Background()
	// zastępnik NFC: zamienia zapis rozłożony „e + akcent” na złożony „é”
	compose := func(pw string) string { return strings.ReplaceAll(pw, "é", "é") }
	h, _ := NewHasher(Config{Params: small, Normalize: compose})
	plain, _ := NewHasher(Config{Params: small})
	composed, decomposed := "kq café zielony", "kq café zielony"
	stored, err := h.Hash(ctx, decomposed)
	if err != nil {
		t.Fatal(err)
	}
	for _, pw := range []string{composed, decomposed} {
		if err := h.Verify(ctx, pw, stored); err != nil {
			t.Errorf("with normalization, %q: %v", pw, err)
		}
	}
	if err := Verify(composed, stored); err != nil {
		t.Errorf("the stored hash is the hash of the normalized password: %v", err)
	}
	stored, _ = plain.Hash(ctx, decomposed)
	if err := plain.Verify(ctx, composed, stored); codeOf(err) != CodeMismatch {
		t.Errorf("without normalization: %v", err)
	}
}

func TestNewHasherConfig(t *testing.T) {
	if _, err := NewHasher(Config{Params: Params{Memory: 1, Time: 1, Parallelism: 1}}); codeOf(err) != CodeParamsInvalid {
		t.Errorf("invalid parameters: %v", err)
	}
	if _, err := NewHasher(Config{MaxConcurrent: -1}); codeOf(err) != CodeParamsInvalid {
		t.Errorf("negative limit: %v", err)
	}
	h, err := NewHasher(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if h.params != DefaultParams() || h.wait != DefaultMaxWait || cap(h.slots) < 1 {
		t.Errorf("defaults: %+v, %v, %d", h.params, h.wait, cap(h.slots))
	}
	long := strings.Repeat("x", MaxLength+1)
	if _, err := h.Hash(context.Background(), long); codeOf(err) != CodeTooLong {
		t.Errorf("too long: %v", err)
	}
}
