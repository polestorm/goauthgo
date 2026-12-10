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

Przyjęte w etapie 2 (2026-12-01) po przeglądzie z tekstem NIST SP 800-63B-4 pkt 3.1.1.2 i ASVS 5.0.0 V6.2
(brzmienie sprawdzone 2026-12-01). Lista haseł: ADR 0004 pkt 2.

| Id | Wymaganie |
|---|---|
| PWD-004 | Biblioteka rozpoznaje bez haszowania skrót, którego parametry kosztu, długość soli albo długość skrótu różnią się od bieżących (`NeedsRehash`); taki skrót nadal się weryfikuje. Policzenie nowego skrótu po udanym logowaniu i jego zapis należą do przepływu logowania (`PWD-015`). |
| PWD-005 | Minimalna długość ustawianego hasła to 15 znaków, gdy hasło jest jedynym składnikiem, i 8 znaków, gdy konto ma drugi składnik; długość liczona w punktach kodowych Unicode. Konfiguracja może te wartości tylko podnieść. |
| PWD-006 | Można ustawić hasło o długości 64 znaków i dłuższe, do stałej granicy 1024 bajtów; ustawienie dłuższego daje błąd ze stałym kodem, a nie obcięcie. Weryfikowane jest całe podane hasło, bez obcinania i bez zmiany wielkości liter; weryfikacja nie ma granicy długości, żeby hasze sprzed jej wprowadzenia działały dalej (rozmiar żądania ogranicza warstwa HTTP). |
| PWD-008 | Przy ustawianiu hasło jest porównywane w całości (nie fragmentami), bez względu na wielkość liter, z osadzoną listą haseł popularnych (10 000 najczęstszych haseł o długości co najmniej 8 znaków, czyli zgodnych z najniższą długością polityki; odtwarzana przez `tools/pwlist` ze źródła w `testdata/sources.json`) oraz ze słowami kontekstowymi od wywołującego i słowami konta (identyfikator logowania); opcjonalnie ze zbiorem haseł wyciekłych podanym przez wywołującego jako funkcja. Listę osadzoną wywołujący może zastąpić albo rozszerzyć. Każde odrzucenie ma stały kod z przyczyną. Biblioteka nie wysyła hasła do żadnej usługi. |
| PWD-011 | `Hasher` ogranicza liczbę równoległych haszowań (parametr; domyślnie liczba procesorów podzielona przez liczbę pasów); żądanie ponad limit czeka nie dłużej niż ustalony czas (domyślnie 5 s) albo do końca kontekstu, a potem dostaje wynik ze stałym kodem, bez haszowania. Napis, którego nie da się zweryfikować, jest odrzucany bez zajmowania miejsca. |

Przyjęte w etapie 5 (2026-12-07), z operacją logowania.

| Id | Wymaganie |
|---|---|
| PWD-015 | Po udanym logowaniu hasłem, którego skrót wymaga przejścia na bieżące parametry (`PWD-004`), operacja logowania liczy skrót na nowo i zapisuje go, nie zmieniając daty zmiany hasła ani znacznika wymuszonej zmiany; nieudany zapis nie unieważnia logowania. Nieudane logowanie niczego nie zmienia. |

Przyjęte w etapie 7 (2026-12-07), z operacjami na koncie.

| Id | Wymaganie |
|---|---|
| PWD-009 | Hasło nie wygasa z upływem czasu (biblioteka nie ma takiej opcji; pytanie otwarte 6). Administrator może oznaczyć konto „wymagana zmiana hasła” (dowód kompromitacji), co kończy jego sesje; takie konto nie dostaje sesji, dopóki w jednej operacji nie poda poprawnych danych logowania i nowego hasła, innego niż dotychczasowe i zgodnego z polityką. |
| PWD-010 | Zmiana hasła wymaga podania hasła bieżącego, sprawdzanego z tymi samymi limitami prób co przy logowaniu, i nowego, zgodnego z polityką (słowa konta: login i jego część przed `@`); zgłasza zdarzenie z powiadomieniem właściciela. |

Status: przyjęte

Przyjęte w etapie 9 (2026-12-10).

| Id | Wymaganie |
|---|---|
| PWD-012 | Domyślne parametry Argon2id to druga opcja zalecana w RFC 9106 pkt 4 (64 MiB, 3 przebiegi, 4 pasma); wybór jest poparty pomiarem czasu i pamięci kandydatów narzędziem `tools/bench`, zapisanym w `docs/results/` (darwin/arm64 i linux/amd64). |
| PWD-013 | Biblioteka nie ma podpowiedzi do hasła ani pytań bezpieczeństwa: w API i w magazynie nie ma na nie pola. |

Status: szkic

Szkic z etapu 0 (2026-11-30); pytanie otwarte 14, czy historia haseł wchodzi do wersji 1.

| Id | Wymaganie |
|---|---|
| PWD-014 | Historia haseł (zakaz powtórzenia ostatnich N) jest opcją domyślnie wyłączoną; przechowuje tylko skróty. |
