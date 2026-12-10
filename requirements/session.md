# Wymagania: sesje

Status: przyjęte

Przyjęte w etapie 3 (2026-12-04) po przeglądzie z tekstem NIST SP 800-63B-4 pkt 5 i 2.2.3 oraz ASVS 5.0.0 V3.3
i V7 (brzmienie sprawdzone 2026-12-04).

| Id | Wymaganie |
|---|---|
| SES-001 | Token sesji ma 256 losowych bitów z `crypto/rand` i powstaje od nowa przy każdym rozpoczęciu i odnowieniu sesji; magazyn dostaje wyłącznie jego skrót SHA-256. Wartość ciasteczka, której biblioteka nie mogła wystawić (zła długość, znak spoza alfabetu, postać niekanoniczna), nie dociera do magazynu. |
| SES-002 | Ciasteczko sesji ma nazwę z przedrostkiem `__Host-` (inna nazwa jest błędem konfiguracji), atrybuty `Secure`, `HttpOnly`, `Path=/`, `SameSite=Lax` (opcja `Strict`), nie ma atrybutu `Domain` i zawiera tylko nieprzezroczysty token. Token trafia do klienta wyłącznie w nagłówku `Set-Cookie`. Domyślnie ciasteczko nie ma terminu ważności (przeglądarka zapomina je przy zamknięciu, NIST pkt 5.1); opcja `Persistent` ustawia `Max-Age` na limit bezwzględny. |
| SES-003 | Sesja ma limit bezczynności (parametr konfiguracji, domyślnie 30 minut) egzekwowany po stronie serwera przy każdym żądaniu; aktywność przesuwa go, a po jego upływie sesja jest zakończona i usunięta z magazynu. Aktywność jest zapisywana najwyżej raz na `TouchInterval` (domyślnie minuta albo dziesiąta część limitu), więc sesja może skończyć się o tyle wcześniej. |
| SES-004 | Sesja ma limit bezwzględny (domyślnie 12 godzin) liczony od ostatniego uwierzytelnienia; po jego upływie jest zakończona niezależnie od aktywności. |
| SES-005 | Sesja powstaje wyłącznie przez `Start`, wołane po udanym uwierzytelnieniu. Po zalogowaniu i po ponownym uwierzytelnieniu (`Renew`) klient dostaje nowy token, a poprzedni przestaje działać, także token podłożony przed logowaniem (ochrona przed utrwaleniem sesji). Ponowne uwierzytelnienie zaczyna oba limity od nowa. |
| SES-006 | Wylogowanie unieważnia sesję w magazynie i każe przeglądarce usunąć ciasteczko; token skopiowany przed wylogowaniem nie daje dostępu. |
| SES-008 | Można zakończyć wszystkie sesje wskazanego konta, wszystkie poza bieżącą i wszystkie sesje wszystkich kont (operacje dla administratora i dla aplikacji po zmianie składnika uwierzytelniania). |
| SES-009 | Sesja zapisuje sposób uwierzytelnienia (np. `password`, `password+totp`) i jego czas tak, jak podał je wywołujący przy `Start`; zmienia je tylko `Renew`. Biblioteka sama nie podnosi zapisanego sposobu. |

Przyjęte w etapie 7 (2026-12-07).

| Id | Wymaganie |
|---|---|
| SES-011 | Po zmianie hasła i po zmianie ustawień TOTP aplikacja może jednym wywołaniem zakończyć wszystkie pozostałe sesje konta; po resecie hasła, po zablokowaniu albo zamknięciu konta i po oznaczeniu hasła do zmiany biblioteka kończy wszystkie sesje sama. |
| SES-012 | Każde żądanie weryfikuje token w magazynie po stronie serwera; sesja wygasła albo zakończona jest odrzucana. Sesje konta, które przestaje być aktywne, biblioteka kończy w chwili zmiany stanu (`flow.SetAccountState`), więc nie ma sesji konta nieaktywnego do odrzucenia. Żądanie z sesją po limicie czasu jest zgłaszane funkcji aplikacji (`session.Config.Expired`, zdarzenie `session-expired`), zanim sesja zostanie usunięta; sesje usunięte przez `Sweep` nie są zgłaszane (przyjęte w etapie 8). |

Status: przyjęte

Przyjęte w etapie 9 (2026-12-10).

| Id | Wymaganie |
|---|---|
| SES-007 | Konto może wylistować swoje sesje, które nie minęły limitu czasu (czas uwierzytelnienia, ostatnia aktywność, adres, identyfikator), oraz zakończyć wybraną po identyfikatorze, wszystkie poza bieżącą albo bieżącą; zakończenie cudzej sesji wymaga niedawnego uwierzytelnienia i jest zgłaszane zdarzeniem. Cudzych sesji konto nie widzi i nie kończy. |
| SES-010 | Limit równoległych sesji konta jest opcją (`session.Config.MaxPerAccount`, domyślnie brak limitu); po jego osiągnięciu kończona jest sesja o najstarszym uwierzytelnieniu albo, z `RefuseOverLimit`, logowanie jest odrzucane stałym kodem. Sesje po limicie czasu nie zajmują miejsca; ponowne logowanie w tej samej przeglądarce zastępuje jej sesję. |
| SES-013 | Obsługa żądania z ważną sesją, bez czasu magazynu, trwa poniżej 50 µs (`tools/bench`, test `TestSessionBudget`). |
