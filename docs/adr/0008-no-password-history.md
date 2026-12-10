# ADR 0008: wersja 1 nie ma historii haseł ani wygasania haseł

Stan: **przyjęte przez właściciela 2026-12-10** (odpowiedź na pytania 6 i 14 z `open-questions.md`, zgodnie
z rekomendacją; historia i wygasanie rozstrzygnięte tego samego dnia osobnymi odpowiedziami).

## Decyzja

Dwie opcje, które ADR 0001 pkt 2 wymieniał „dla odbiorców, których procedury tego wymagają”, nie wchodzą do
wersji 1:

- **historia haseł**, czyli zakaz powtórzenia ostatnich N haseł (szkic `PWD-014`); szkic wymagania jest usunięty;
- **wygasanie haseł**, czyli wymuszona zmiana po upływie czasu; wymagania na nie nigdy nie było, a `PWD-009`
  mówi wprost, że hasło nie wygasa.

ADR 0001 pkt 2 jest poprawiony.

## Powody

- Żaden punkt mapy norm (`requirements/standards.md`) ich nie wymaga. NIST SP 800-63B-4 pkt 3.1.1.2 zabrania
  wymagać okresowej zmiany haseł i odradza reguły składu; ASVS 5.0.0 V6.2.10 mówi, że hasło jest ważne do
  kompromitacji albo zmiany przez użytkownika, i nie ma wymagania o historii.
- Part 11 §11.300(b) (okresowa kontrola, wycofywanie i zmiana identyfikatorów i haseł) jest pokryty inaczej:
  `PWD-009` (wymuszona zmiana po dowodzie kompromitacji), `ACC-003` i obowiązek aplikacji `CR-011` (okresowy
  przegląd kont).
- Historia kosztuje nową tabelę, migrację, interfejs w `store` i przypadki w `storetest` (ADR 0005), a pierwszy
  odbiorca nie prosi o żadną z tych opcji.
- Hasło ujawnione jest zatrzymywane inaczej: lista haseł popularnych, zbiór haseł z wycieków od aplikacji
  (`CR-018`) i wymuszona zmiana hasła po dowodzie kompromitacji.

## Skutki

- Biblioteka nie przechowuje dawnych skrótów haseł. Jedyny wyjątek od „nowe hasło może być dowolne” to wymuszona
  zmiana: nowe hasło nie może być tym, które trzeba zmienić.
- Biblioteka nie ma opcji wygasania. Aplikacja, której procedura wymaga okresowej zmiany, może ją zrobić sama:
  konto podaje czas ostatniej zmiany hasła, a administrator (albo zadanie aplikacji) oznacza konto „wymagana
  zmiana hasła”.
- Gdy odbiorca poprosi o historię albo wygasanie, wracają jako nowe wymaganie z własnym ADR.
