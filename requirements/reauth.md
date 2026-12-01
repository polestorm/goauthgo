# Wymagania: ponowne uwierzytelnienie

Status: szkic

Szkic z etapu 0 (2026-11-30); przegląd z interfejsem `Reauthenticator` z `gosigngo`, Part 11 §11.200(a)
i NIST SP 800-63B-4 pkt 5.2 na początku etapu 8.

| Id | Wymaganie |
|---|---|
| REA-001 | Ponowne uwierzytelnienie sprawdza w bieżącej sesji wszystkie składniki konta (hasło oraz TOTP, jeśli włączone) i zwraca sposób (np. `password+totp`) oraz czas. |
| REA-002 | Nieudane próby ponownego uwierzytelnienia są liczone osobno od logowania, każda emituje zdarzenie, a po przekroczeniu limitu sesja jest kończona. |
| REA-003 | Adapter realizuje interfejs `Reauthenticator` z `gosigngo` bez importu `gosigngo` w bibliotece. |
| REA-004 | Operacje wrażliwe (zmiana adresu e-mail, hasła i ustawień TOTP, wydanie kodów zapasowych, zakończenie innych sesji) wymagają ponownego uwierzytelnienia nie starszego niż ustalony czas. |
| REA-005 | Udane ponowne uwierzytelnienie wymienia token sesji i zeruje oba limity czasu sesji. |
