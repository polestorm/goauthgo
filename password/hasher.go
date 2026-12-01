package password

import (
	"context"
	"runtime"
	"time"
)

// DefaultMaxWait is how long a call of a [Hasher] waits for a free slot when [Config.MaxWait] is zero.
const DefaultMaxWait = 5 * time.Second

// Config configures a [Hasher]. The zero value is usable.
type Config struct {
	// Params are the cost parameters of new hashes. The zero value means [DefaultParams].
	Params Params
	// MaxConcurrent is the greatest number of hashing operations that run at the same time; each one holds
	// Params.Memory kibibytes (more when it verifies an older hash with larger parameters). Zero means the number
	// of CPUs the program may use divided by Params.Parallelism, at least 1.
	MaxConcurrent int
	// MaxWait is how long a call waits for a free slot before it fails with [CodeBusy]. Zero means
	// [DefaultMaxWait]; a negative value means no waiting.
	MaxWait time.Duration
	// Normalize, when not nil, is applied to every password before it is hashed or verified, for example Unicode
	// normalization to NFC. Nil means the password is used exactly as given. Changing the function makes existing
	// hashes of the affected passwords unverifiable.
	Normalize func(password string) string
}

// Hasher hashes and verifies passwords with a limit on the number of concurrent operations, so that a burst of
// login requests cannot exhaust the memory of the server. Create one with [NewHasher] and share it; it is safe for
// concurrent use.
type Hasher struct {
	params    Params
	wait      time.Duration
	normalize func(string) string
	slots     chan struct{}
}

// NewHasher returns a Hasher. The error is an [*Error] with [CodeParamsInvalid] when the parameters are outside
// the accepted bounds or MaxConcurrent is negative.
func NewHasher(c Config) (*Hasher, error) {
	if c.Params == (Params{}) {
		c.Params = DefaultParams()
	}
	if !c.Params.valid() {
		return nil, fail(CodeParamsInvalid, "Argon2id parameters are outside the accepted bounds")
	}
	if c.MaxConcurrent < 0 {
		return nil, fail(CodeParamsInvalid, "the limit of concurrent operations is negative")
	}
	if c.MaxConcurrent == 0 {
		c.MaxConcurrent = max(1, runtime.GOMAXPROCS(0)/int(c.Params.Parallelism))
	}
	if c.MaxWait == 0 {
		c.MaxWait = DefaultMaxWait
	}
	return &Hasher{
		params: c.Params, wait: c.MaxWait, normalize: c.Normalize, slots: make(chan struct{}, c.MaxConcurrent),
	}, nil
}

// Hash returns the PHC string of the password, like the function [Hash], with the parameters of the Hasher. It
// fails with [CodeBusy], without hashing, when no slot becomes free within the waiting time or ctx is done first.
func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	if h.normalize != nil {
		password = h.normalize(password)
	}
	if len(password) > MaxLength {
		return "", fail(CodeTooLong, "the password is longer than 1024 bytes")
	}
	if err := h.acquire(ctx); err != nil {
		return "", err
	}
	defer h.release()
	return Hash(password, h.params)
}

// Verify reports whether the password matches the stored PHC string, like the function [Verify]. A string that
// cannot be used is refused before a slot is taken. Verify fails with [CodeBusy], without hashing, when no slot
// becomes free within the waiting time or ctx is done first.
func (h *Hasher) Verify(ctx context.Context, password, encoded string) error {
	if _, err := parsePHC(encoded); err != nil {
		return err
	}
	if h.normalize != nil {
		password = h.normalize(password)
	}
	if err := h.acquire(ctx); err != nil {
		return err
	}
	defer h.release()
	return Verify(password, encoded)
}

// NeedsRehash reports whether the stored PHC string was made with parameters other than those of the Hasher; see
// the function [NeedsRehash].
func (h *Hasher) NeedsRehash(encoded string) bool {
	return NeedsRehash(encoded, h.params)
}

func (h *Hasher) acquire(ctx context.Context) error {
	select {
	case h.slots <- struct{}{}:
		return nil
	default:
	}
	if h.wait > 0 {
		t := time.NewTimer(h.wait)
		defer t.Stop()
		select {
		case h.slots <- struct{}{}:
			return nil
		case <-t.C:
		case <-ctx.Done():
		}
	}
	return fail(CodeBusy, "too many passwords are being hashed at the same time")
}

func (h *Hasher) release() { <-h.slots }
