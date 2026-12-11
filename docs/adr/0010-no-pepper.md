# ADR 0010: wersja 1 nie ma dodatkowej operacji z tajnym kluczem („pieprzu”)

Stan: **przyjęte przez właściciela 2026-12-11** (odpowiedź na pytanie 10 z `open-questions.md`, zgodnie
z rekomendacją).

## Decyzja

Biblioteka w wersji 1 zapisuje hasło jako skrót Argon2id z solą i nie wykonuje na nim dodatkowej operacji
z tajnym kluczem trzymanym poza bazą. Nie ma takiej opcji w konfiguracji.

## Odstępstwo od NIST

NIST SP 800-63B-4 pkt 3.1.1.2 zaleca (SHOULD) dodatkową iterację funkcji z kluczem znanym tylko weryfikatorowi,
przechowywanym osobno od skrótów. To zalecenie, nie wymaganie; wiersz `STD-078` mapy norm jest spełniony w części
wymaganej (skrót z solą, funkcja haszowania haseł, zapis schematu i kosztu), a zalecenia o kluczu wersja 1 nie
realizuje. ASVS 5.0.0 pieprzu nie wymaga.

## Powody

- Pieprz chroni przed jednym zdarzeniem: kradzieżą samej bazy (kopia zapasowa, wstrzyknięcie SQL) bez dostępu do
  serwera aplikacji. Przy przejęciu serwera napastnik ma też klucz.
- Odbiorcy instalują aplikacje u siebie (on-premise). Klucz trzeba by u każdego chronić i archiwizować osobno od
  bazy, a jego utrata unieważnia wszystkie hasła naraz: każdy użytkownik przechodzi reset.
- Wymiana klucza wymaga identyfikatora klucza w zapisanym skrócie, czyli zmiany formatu PHC, przejścia przy
  logowaniu i współistnienia ze skrótami bez pieprzu (istniejące hasze `gopasshashgo` go nie mają).
- Pierwszy odbiorca o pieprz nie prosi, a ADR 0001 go nie wymienia.
- Zgadywanie offline po kradzieży bazy ogranicza koszt Argon2id (64 MiB, 3 przebiegi) i polityka haseł: długość
  co najmniej 15 znaków i lista haseł popularnych.

## Skutki

- Kto zdobędzie kopię bazy, może zgadywać hasła offline w tempie, na jakie pozwala Argon2id. Ochrona kopii
  zapasowych i bazy należy do aplikacji i jej operatora.
- README podaje to jako znane ograniczenie wersji 1.
- Gdy odbiorca poprosi o pieprz, wraca jako nowe wymaganie z własnym ADR: klucz od wywołującego, identyfikator
  klucza w zapisie, przejście przy logowaniu i nowa kampania `FuzzParsePHC`.
