# Wymagania: ponowne uwierzytelnienie

Status: przyjęte

Przyjęte w etapie 8 (2026-12-08) po przeglądzie z interfejsem `Reauthenticator` z `gosigngo` (`ceremony`),
21 CFR 11.200(a)(1), ASVS 5.0.0 V7.2.4, V7.5.1, V7.5.2 i NIST SP 800-63B-4 pkt 5.2.

| Id | Wymaganie |
|---|---|
| REA-001 | Ponowne uwierzytelnienie sprawdza w bieżącej sesji składniki konta tej sesji: `Reauthenticate` hasło oraz kod jednorazowy albo zapasowy, jeśli konto ma potwierdzony generator; `ConfirmIdentity` to samo (`AllComponents`) albo samo hasło (`OneComponent`, kolejne podpisy serii według 21 CFR 11.200(a)(1)(i)). Wynik podaje konto, odniesienie do sesji, sposób (`password`, `password+totp`, `password+backup`) i czas. Login z żądania nie jest używany. |
| REA-002 | Nieudane próby ponownego uwierzytelnienia liczy licznik sesji (`reauth`), osobny od liczników logowania, więc posiadacz przejętej sesji nie zablokuje hasła właściciela. Próba jest liczona przed sprawdzeniem; brak kodu przy koncie z drugim składnikiem też jest porażką. Każda odmowa emituje zdarzenie `reauth-failed`. Porażka, która dopełnia limit (domyślnie 5 z rzędu, `ReauthAttempts`), kończy sesję (`reauth-session-ended`); wcześniej obowiązują opóźnienia polityki konta. Sukces zeruje licznik. |
| REA-003 | Adapter w osobnym module `adapters/gosigngo` realizuje interfejs `ceremony.Reauthenticator` z `gosigngo` operacją `ConfirmIdentity`; moduł biblioteki nie importuje `gosigngo`. Sesja dociera do adaptera w kontekście żądania (`session.NewContext`), a żądanie podpisu wskazujące inną sesję jest odrzucane. Drukowane imię i nazwisko podpisującego podaje funkcja aplikacji. Hasło i kod nie trafiają do błędów ani zdarzeń. |
| REA-004 | Operacje wrażliwe wymagają uwierzytelnienia nie starszego niż `FreshFor` (domyślnie 10 minut; inaczej `reauth-required`): zmiana loginu, zapis i wyłączenie generatora TOTP, zakończenie pozostałych sesji; nowe kody zapasowe wymagają sesji z kodem jednorazowym, a zmiana hasła podania bieżącego hasła. `Reauthenticate` przywraca świeżość sesji. |
| REA-005 | Udane `Reauthenticate` wymienia token sesji (stary przestaje działać) i zaczyna oba limity czasu od nowa. `ConfirmIdentity` nie zmienia sesji, bo nie ma odpowiedzi HTTP, i nie czyni sesji świeżą dla operacji z REA-004: potwierdza jedną czynność. |
