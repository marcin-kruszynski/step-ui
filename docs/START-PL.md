# Step UI z własnym kontenerem Step CA

To lokalna próba w izolacji. Wydanie 4.0.0 wycofano. Nazwy obrazów próbnych odnoszą się do lokalnego rejestru testowego. Nie ma publicznego wydania. Użyj Docker Engine 29 z magazynem containerd i Compose 5.8.1 na Linuksie AMD64 lub ARM64.

1. Zapisz [jeden plik Compose](../compose.trial.yml) jako `compose.yml` w nowym prywatnym katalogu. W próbie użyj nazwy lokalnego obrazu z laboratorium.
2. Wykonaj `docker compose up -d`. Zestaw przygotuje osobny oficjalny Step CA, oddzielny magazyn klucza głównego i zaufane połączenie z panelem. Poczekaj na stan healthy w `docker compose ps`.
3. Na tym komputerze wykonaj `docker compose exec step-ui ./main admin create`. Podaj nazwę i unikatowe hasło o długości co najmniej 12 znaków. Zaloguj się na http://localhost:3000. CA działa lokalnie na porcie 9000.

Możesz też zamontować prywatny plik tylko do odczytu w step-ui i ustawić INITIAL_ADMIN_USERNAME oraz INITIAL_ADMIN_PASSWORD_FILE ze ścieżką wewnątrz kontenera. Usuń te ustawienia po założeniu konta.

## Aktualizacja

Zmień tylko numer na końcu `x-ui` i wykonaj `docker compose up -d`. Zachowaj katalog, nazwę projektu, ukryty katalog `.step-ui`, wolumeny, porty i obraz CA. Nie używaj `down -v`.

## Istniejący panel

Wstrzymaj zapisy. W pierwotnym projekcie ze starym plikiem wykonaj raz `docker compose down`. Sprawdź zatrzymanie obu usług panelu i lokalnego CA. Zastąp definicje usług w tym samym pliku wersją [z dotychczasowym lokalnym CA](../compose.bundled-existing.yml) albo [z zewnętrznym CA i ./data](../compose.existing.yml). Zachowaj ustawienia, UID/GID, montowania sekretów, OIDC, sieć i HTTPS dla step-ui. Jeśli COMPOSE_FILE zawierał dodatkowy plik CA, usuń ten wpis. Wykonaj `docker compose up -d`.

Aktywne dane są w `current/store/data` wolumenu state, kopia sprzed migracji w `current/store/backup`. Zachowaj zatrzymane oryginały. Wolumen escrow z kluczem głównym i kopiami urzędu przechowuj osobno. Po błędzie przywróć pasujący komplet. Przed nowymi operacjami można wrócić do zatrzymanego pierwotnego zestawu. Po nowych operacjach najpierw uzgodnij historię z CA. Nie ponawiaj niepewnego podpisu.

## Mam już zewnętrzny CA

Dla nowego panelu użyj [pliku bez lokalnego CA](../compose.external.yml). Ustaw adres HTTPS CA_URL, zaufany odcisk CA_ROOT_FINGERPRINT i nazwę JWK PROVISIONER_NAME. Zamontuj sekret tylko do odczytu w step-ui i ustaw PROVISIONER_PASSWORD_FILE albo podaj PROVISIONER_PASSWORD w środowisku. Uruchom panel i utwórz administratora jak wyżej. Ten wariant pobiera wyłącznie obraz aplikacji.
