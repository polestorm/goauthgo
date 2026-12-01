# ADR 0004: normalizacja Unicode przez wywołującego i lista haseł zakazanych

Stan: **przyjęte przez właściciela 2026-12-01** (odpowiedzi na pytania 12 i 5 z `open-questions.md`).

## Kontekst

Biblioteka standardowa Go nie ma normalizacji Unicode, a moduł nie ma zależności (ADR 0001). ADR 0003 pkt 3
zostawił NFC jako opcję dla haseł; ta sama sprawa wraca przy adresie e-mail jako identyfikatorze logowania
(etap 3). Etap 2 potrzebuje listy haseł popularnych, działającej bez sieci.

## Decyzja

1. **Normalizację wykonuje funkcja podana przez wywołującego.** Biblioteka nie ma własnych tablic Unicode.
   Domyślnie nie normalizuje: hasło jest haszowane tak, jak je otrzymano (`PWD-007`), a identyfikator logowania
   porównywany według reguł zapisanych w etapie 3. Aplikacja, która chce NFC, podaje funkcję (np. opartą na
   `golang.org/x/text/unicode/norm`); biblioteka woła ją w tych samych miejscach przy zapisie i przy weryfikacji.
   Dokumentacja ostrzega, że bez normalizacji dwa zapisy tego samego adresu to dwa identyfikatory.
2. **Lista haseł zakazanych: lista popularnych haseł na licencji otwartej, osadzona w binarce, z możliwością
   podania własnej.** Biblioteka sprawdza hasło bez sieci. Wywołujący może listę zastąpić albo uzupełnić.
   Źródło wybiera etap 2 po sprawdzeniu licencji z tekstem w ręku; plik trafia do `NOTICE` i do
   `docs/provenance.md`, a narzędzie w `tools/` odtwarza go ze źródła przypiętego commitem i sumą kontrolną.

## Skutki

- Miejsce na funkcję normalizującą w API haseł powstaje w etapie 2, w API kont w etapie 3.
- Osadzona lista powiększa binarkę; rozmiar zapisze etap 2 w `docs/testing.md`.
- Sprawdzanie w zrzucie Have I Been Pwned nie wchodzi do v1 (wymaga sieci albo kilkudziesięciu GB danych).
