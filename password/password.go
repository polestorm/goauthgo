package password

import (
	"crypto/rand"
	"crypto/subtle"

	"github.com/polestorm/goauthgo/internal/argon2"
)

// Params are the cost parameters of Argon2id (RFC 9106, section 3.1).
type Params struct {
	// Memory is the memory size m in kibibytes, from 8·Parallelism to 2097152 (2 GiB).
	Memory uint32
	// Time is the number of passes t, from 1 to 255.
	Time uint32
	// Parallelism is the number of lanes p, from 1 to 255. One call runs this many goroutines.
	Parallelism uint8
}

// Bounds of the parameters this package produces and accepts. The bounds of the salt and the digest are those of
// the PHC string format for Argon2.
const (
	maxMemory = 1 << 21 // KiB; the first recommended option of RFC 9106 section 4
	maxTime   = 255
	minSalt   = 8
	maxSalt   = 48
	minDigest = 12
	maxDigest = 64

	saltLength   = 16 // bytes of a new salt (RFC 9106 section 4: 128 bits)
	digestLength = 32 // bytes of a new digest (RFC 9106 section 4: 256 bits)
)

// DefaultParams returns the second recommended option of RFC 9106, section 4: 64 MiB of memory, 3 passes and
// 4 lanes. It suits a server that cannot give 2 GiB to one login.
func DefaultParams() Params {
	return Params{Memory: 64 * 1024, Time: 3, Parallelism: 4}
}

func (p Params) valid() bool {
	return p.Parallelism >= 1 && p.Time >= 1 && p.Time <= maxTime &&
		p.Memory >= 8*uint32(p.Parallelism) && p.Memory <= maxMemory
}

// Hash returns the PHC string of the password with a fresh random salt. The password is hashed exactly as given.
// The error is an [*Error] with [CodeParamsInvalid] when p is outside the accepted bounds and with [CodeTooLong]
// when the password is longer than [MaxLength] bytes.
func Hash(password string, p Params) (string, error) {
	if len(password) > MaxLength {
		return "", fail(CodeTooLong, "the password is longer than 1024 bytes")
	}
	if !p.valid() {
		return "", fail(CodeParamsInvalid, "Argon2id parameters are outside the accepted bounds")
	}
	h := phc{params: p, salt: make([]byte, saltLength)}
	rand.Read(h.salt) // never fails: crypto/rand aborts the program when the system has no randomness
	h.digest = derive(password, &h, digestLength)
	return h.encode(), nil
}

// Verify reports whether the password matches the stored PHC string. It returns nil when it does, an [*Error] with
// [CodeMismatch] when it does not, and an [*Error] with one of the CodeHash codes when the string cannot be used.
// The digests are compared in constant time. Verify puts no limit on the length of the password, so that hashes
// made before the limit of [Hash] existed keep working; limit the size of the request in the application.
func Verify(password, encoded string) error {
	h, err := parsePHC(encoded)
	if err != nil {
		return err
	}
	digest := derive(password, h, len(h.digest))
	if subtle.ConstantTimeCompare(digest, h.digest) != 1 {
		return fail(CodeMismatch, "the password does not match")
	}
	return nil
}

// NeedsRehash reports whether the stored PHC string was made with cost parameters other than p, or with a salt or
// a digest of a length other than [Hash] produces. Call it after a successful [Verify] and, when it returns true,
// store a new hash of the password the user has just given. It does no hashing. For a string that Verify would
// refuse it returns false, because there is nothing to migrate.
func NeedsRehash(encoded string, p Params) bool {
	h, err := parsePHC(encoded)
	if err != nil {
		return false
	}
	return h.params != p || len(h.salt) != saltLength || len(h.digest) != digestLength
}

func derive(password string, h *phc, length int) []byte {
	pw := []byte(password)
	defer clear(pw)
	return argon2.Key(&argon2.Input{
		Type: argon2.TypeID, Password: pw, Salt: h.salt,
		Time: h.params.Time, Memory: h.params.Memory, Lanes: uint32(h.params.Parallelism), TagLength: uint32(length),
	})
}
