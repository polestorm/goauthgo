// Package password hashes passwords with Argon2id (RFC 9106) and verifies them.
//
// A hash is stored as a PHC string, which carries the cost parameters and the salt next to the digest:
//
//	$argon2id$v=19$m=65536,t=3,p=4$<salt>$<digest>
//
// [Hash] draws a fresh 16-byte salt from crypto/rand for every call and produces a 32-byte digest. [Verify] reads
// the parameters from the stored string, so hashes made with older parameters keep working after the parameters
// are raised.
//
// Argon2id and BLAKE2b are implemented in this module from the text of RFC 9106 and RFC 7693. They are checked
// against all test vectors of both documents and against golang.org/x/crypto/argon2 on random inputs (see
// docs/testing.md in the repository).
//
// # What Verify accepts
//
// Verify accepts only the canonical form of an Argon2id version 19 string: the parameters m, t and p in that
// order, written in decimal without leading zeros, and the salt and digest in Base64 without padding. Strings with
// a key identifier or associated data are rejected, because this package has no key to use with them. The
// parameters must lie within fixed bounds: m from 8·p to 2097152 KiB (2 GiB), t from 1 to 255, p from 1 to 255,
// the salt from 8 to 48 bytes and the digest from 12 to 64 bytes. The bounds keep a damaged or hostile string from
// asking for an absurd amount of memory or time; they do not make it safe to verify strings that come from an
// untrusted source, because 2 GiB is still a large allocation.
//
// # Passwords are bytes
//
// The password is hashed exactly as given, byte for byte, without Unicode normalization, trimming or truncation.
// Two spellings of the same text that differ in normalization form are different passwords.
//
// # Cost
//
// One call to Hash or Verify allocates the memory named by the parameter m and runs p goroutines. Limit the number
// of concurrent calls in the application, or a burst of login requests can exhaust the memory of the server.
//
// Every error is an [*Error] with a fixed [Code]. Messages never contain the password or the hash. The package
// reads no files and opens no connections.
package password
