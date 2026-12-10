# Projekt

Stan: 2026-12-08. Istnieją `password`, `store`, `memstore`, `sqlstore`, `storetest`, `session`, `csrf`, `httpauth`,
`throttle`, `totp`, `event`, `flow` (logowanie z drugim składnikiem, konta, zmiana i reset hasła, TOTP, ponowne uwierzytelnienie),
`internal/argon2` i `internal/blake2b`; reszta to plan.

## Pakiety

```
httpauth     pośrednik net/http: sesja w kontekście żądania, wymaganie zalogowania, HTMX
flow         operacje wysokiego poziomu: Login, Logout, ChangePassword, EnrollTOTP, RequestReset, Reset, Reauthenticate
account      konto, identyfikator logowania, stany, ponowne przypisanie
password     Argon2id (PHC), polityka, lista zakazanych, migracja haszy
session      identyfikatory, ciasteczka, limity czasu, obrót
csrf         CrossOriginProtection + token
throttle     liczniki, opóźnienia, blokady
totp         HOTP/TOTP, otpauth, kody zapasowe
reset        tokeny jednorazowe
event        kody zdarzeń, hak
store        rekordy i interfejsy magazynu, błędy ze stałymi kodami
memstore     magazyn w pamięci (testy, demo)
sqlstore     magazyn w PostgreSQL przez database/sql (ADR 0005)
storetest    testy zgodności dla każdej implementacji magazynu
internal/argon2, internal/blake2b   (ADR 0002)
internal/attack                     katalog ataków K3 jako test całego stosu (docs/attacks.md)
```

`flow` jest jedynym miejscem, które łączy pakiety; aplikacja może użyć `flow` albo złożyć własny przepływ z części.

`adapters/gosigngo` to osobny moduł (własny `go.mod`), który łączy `flow.ConfirmIdentity` z interfejsem
`ceremony.Reauthenticator` biblioteki `gosigngo`; moduł biblioteki nie ma przez to żadnej zależności.

`cmd/demo` (aplikacja demonstracyjna), `internal/project` (testy całego repozytorium), `internal/attack` i `internal/testkit` nie należą
do biblioteki. `net/http` wolno importować tylko pakietom `httpauth`, `csrf` i `session`, `database/sql` tylko `sqlstore`,
`testing` tylko `storetest` (`SAFE-001`).

## Zasady

- każda operacja `flow` zwraca wynik ze stałym kodem i emituje zdarzenie przed zwróceniem;
- czas przez interfejs zegara (testy przesuwają czas);
- nic nie jest zapisywane w postaci jawnej poza danymi, które nie są sekretem.
