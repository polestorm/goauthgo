# Wymagania: hasła

Status: przyjęte

Przyjęte w etapie 1 (2026-12-01) po przeglądzie z tekstem RFC 9106, RFC 7693 i specyfikacji napisów PHC
(`testdata/sources.json`). Numery punktów norm podaje `standards.md`.

| Id | Wymaganie |
|---|---|
| PWD-001 | Skrót hasła liczy Argon2id zgodny z RFC 9106: wszystkie wektory z pkt 5 (Argon2d, Argon2i, Argon2id) z wartościami pośrednimi pamięci i przykład ze specyfikacji napisów PHC, na BLAKE2b zgodnym z RFC 7693 (przykład z dodatku A, test własny z dodatku E, wektor początkowy wyliczony z definicji). Wynik jest równy wynikowi `x/crypto/argon2` na co najmniej 10⁵ losowych wejściach (`tools/compare`, wynik w `docs/results/`). |
| PWD-002 | Skrót jest zapisywany w formacie PHC `$argon2id$v=19$m=…,t=…,p=…$sól$skrót` (B64: Base64 bez dopełnienia). Parser przyjmuje tylko postać kanoniczną Argon2id w wersji 19 (parametry w kolejności m, t, p, zapis dziesiętny bez zer wiodących, bez `keyid` i `data`, bez znaków spoza alfabetu B64 i bez niezerowych bitów końcowych), z parametrami w granicach: m od 8·p do 2097152 KiB, t 1–255, p 1–255, sól 8–48 bajtów, skrót 12–64 bajtów. Każde odstępstwo daje błąd ze stałym kodem, zanim zacznie się haszowanie. Każdy hasz z korpusu w formacie `gopasshashgo` (liczony przez `x/crypto`) weryfikuje się bez zmian. |
| PWD-003 | Każdy skrót ma własną sól 16 bajtów z `crypto/rand` i długość 32 bajtów; sól i parametry kosztu są zapisane w napisie PHC. |
| PWD-007 | Nie ma reguł składu: hasłem może być każdy ciąg bajtów (drukowalne znaki ASCII, spacja, znaki Unicode). Haszowane są bajty hasła w otrzymanej postaci, bez normalizacji Unicode, obcinania i zmiany wielkości liter (ADR 0003 pkt 3). Normalizację NFC, jeśli aplikacja jej chce, wykonuje wywołujący (ADR 0004 pkt 1). |

Status: szkic

Szkic z etapu 0 (2026-11-30); przegląd z NIST SP 800-63B-4 pkt 3.1.1 i ASVS V6.2 na początku etapu 2.

| Id | Wymaganie |
|---|---|
| PWD-004 | Po udanym logowaniu hasłem, którego skrót ma parametry inne niż bieżące, biblioteka liczy skrót na nowo z bieżącymi parametrami i zapisuje go; nieudany zapis nie unieważnia logowania. |
| PWD-005 | Minimalna długość hasła to 15 znaków, gdy hasło jest jedynym składnikiem, i 8 znaków, gdy konto ma włączony drugi składnik; długość liczona w punktach kodowych Unicode. Konfiguracja może te wartości tylko podnieść. |
| PWD-006 | Przyjmowane są hasła o długości co najmniej 64 znaków; górna granica (stała, zapisana w dokumentacji) ogranicza koszt haszowania i daje błąd, a nie obcięcie. Weryfikowane jest całe hasło, bez obcinania i bez zmiany wielkości liter. |
| PWD-008 | Przy ustawianiu i zmianie hasło jest porównywane w całości z listą zakazanych: osadzoną listą haseł popularnych (co najmniej 3000 pozycji zgodnych z polityką długości), listą słów kontekstowych od wywołującego (w tym identyfikator logowania) i opcjonalnym zbiorem haseł wyciekłych od wywołującego. Odrzucenie ma stały kod z przyczyną. |
| PWD-009 | Hasło nie wygasa z upływem czasu, chyba że wywołujący włączy taką opcję (domyślnie wyłączona, pytanie otwarte 6). Konto można oznaczyć „wymagana zmiana hasła” (dowód kompromitacji, reset przez administratora): logowanie kończy się wtedy wymuszoną zmianą. |
| PWD-010 | Zmiana hasła wymaga podania hasła bieżącego i nowego; emituje zdarzenie. |
| PWD-011 | Liczba równoległych haszowań jest ograniczona (parametr); żądanie ponad limit czeka nie dłużej niż ustalony czas, a potem dostaje wynik ze stałym kodem, bez haszowania. |
| PWD-012 | Domyślne parametry Argon2id są skalibrowane i zapisane z pomiarem czasu i pamięci (`tools/bench`, `docs/results/`). |
| PWD-013 | Biblioteka nie ma podpowiedzi do hasła ani pytań bezpieczeństwa: w API i w magazynie nie ma na nie pola. |
| PWD-014 | Historia haseł (zakaz powtórzenia ostatnich N) jest opcją domyślnie wyłączoną; przechowuje tylko skróty. |
