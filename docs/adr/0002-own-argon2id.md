# ADR 0002: własne Argon2id i BLAKE2b

Stan: **przyjęta 2026-11-30** (decyzja właściciela; rozstrzyga pytanie 1).

## Decyzja

Argon2id (RFC 9106) i BLAKE2b (RFC 7693) piszemy od zera w `internal/argon2` i `internal/blake2b`, bez
`golang.org/x/crypto`. Poprawność dowodzą: wszystkie wektory obu RFC, weryfikacja korpusu haszy `gopasshashgo`
(format PHC, dziś liczonych przez `x/crypto/argon2`) i porównanie z `x/crypto/argon2` jako czarną skrzynką na co
najmniej 10⁵ losowych wejściach w osobnym module `tools/compare`. Kodu `x/crypto` nie czytamy.

## Konsekwencje

+ moduł bez zależności spoza biblioteki standardowej (zasada „I” ROADIE);
+ istniejące hasła działają bez migracji;
− kod kryptograficzny do utrzymania; wydajność mierzona wobec `x/crypto` (K7), a różnica opisana.
