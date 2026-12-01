# Rodowód kodu

## Źródła, z których piszemy

- NIST SP 800-63B-4 (Digital Identity Guidelines: Authentication), NIST SP 800-63-4;
- OWASP ASVS (wersja przypięta w ADR; CC BY-SA), OWASP Cheat Sheets (Authentication, Session Management,
  Password Storage, CSRF Prevention, Forgot Password, Multifactor Authentication) — jako opis wymagań, nie kodu;
- RFC 9106 (Argon2), RFC 7693 (BLAKE2), RFC 4226 (HOTP), RFC 6238 (TOTP), RFC 6265 i projekt 6265bis (ciasteczka),
  W3C Fetch Metadata Request Headers, specyfikacja formatu napisów PHC (C2SP `phc-strings.md`, przypięta
  w `testdata/sources.json`), Key Uri Format (`otpauth://`, opis publiczny);
- 21 CFR Part 11 §11.300, EU GMP Aneks 11 pkt 12 (teksty publiczne).

## Czego nie robimy

Nie czytamy, nie kopiujemy i nie przenosimy kodu: `golang.org/x/crypto/argon2` i `blake2b`, authboss,
gorilla/sessions, gorilla/csrf, alexedwards/scs, justinas/nosurf, pquerna/otp, xlzd/gotp, referencyjnej implementacji
Argon2 w C (phc-winner-argon2), libsodium, frameworków uwierzytelniania innych języków.

## Kod przeniesiony z własnych projektów

`tools/fetch`, `tools/fuzz`, `internal/testkit/api.go` i testy `internal/project` przeniesiono z `gosigngo` (to samo
autorstwo i licencja) i dostosowano; każdy plik mówi to w komentarzu.

## Skąd są hasze w `password/testdata/gopasshashgo.txt`

Liczy je `golang.org/x/crypto/argon2` wywołane w `tools/compare` (czarna skrzynka), z parametrami i w formacie
naszego modułu `gopasshashgo`, dla haseł wyliczanych funkcją `testkit.CorpusPassword`. Plik nie zawiera haseł ani
haszy prawdziwych kont; test `TestCorpusReproducible` w `tools/compare` odtwarza go bajt w bajt. RFC 7693 zawiera
w dodatku C kod referencyjny BLAKE2b w C: z dodatku wzięliśmy tylko stałe wektora początkowego (sprawdzone testem
z definicji), algorytm jest napisany z pseudokodu z pkt 3.

## Co wolno

- uruchamiać `x/crypto/argon2`, `argon2` CLI i aplikacje TOTP jako czarną skrzynkę (`tools/compare`);
- używać `crypto/*`, `net/http` (w tym `CrossOriginProtection`), `crypto/subtle` z biblioteki standardowej.
