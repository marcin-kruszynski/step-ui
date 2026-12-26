# Step UI 4.0.0 na Linuksie

Po publikacji [wydania stabilnego](https://github.com/marcin-kruszynski/step-ui/releases/tag/v4.0.0) wybierz zewnętrzny Step CA. Potrzebujesz Docker Engine 29 z magazynem containerd, Compose 5.8.1, Bash, narzędzi GNU i Pythona 3.10 lub nowszego. Nie trzeba kompilować aplikacji.

## Pobranie i kontrola

Wykonaj [blok pobierania i sprawdzania](online.md#verify-the-installer) w Bash. Wybiera architekturę serwera, tworzy pusty prywatny katalog i sprawdza sumę SHA256SUMS z opisu wydania, następnie archiwum. Podaj pełny digest indeksu z tego samego wydania. Zapisz ścieżkę nowego projektu. Gdy brakuje potwierdzonych sum, publicznego pakietu albo właściwej wersji, przerwij instalację.

Zalecane ustawienie to `STEP_UI_IMAGE=ghcr.io/marcin-kruszynski/step-ui@sha256:…` z pełną sumą zamiast wielokropka. Dostarczone pliki i kreator zawierają już właściwą wartość. Tagi v4.0.0 i 4.0.0 są stałe. Kanały 4.0, 4 i latest mogą się zmienić.

## Pierwsza instalacja

W tym samym katalogu, jako zwykły użytkownik, wykonaj

```bash
export STEP_UI_UID="$(id -u)" STEP_UI_GID="$(id -g)"
mkdir -m 700 data tls
bash setup.sh pull
bash setup.sh new
```

Wpisz NEW. Wybierz dostęp lokalny i HTTP na porcie 3000. Podaj adres HTTPS osiągalny z kontenera, sprawdzony niezależnie odcisk SHA-256 korzenia CA, nazwę i hasło wystawcy JWK. Utwórz administratora w terminalu i zaloguj się na http://localhost:3000. Zewnętrzny CA nie wymaga obrazu Smallstep. Nie omijaj kontroli instalatora przez bezpośrednie uruchomienie usług Compose.

## Opcjonalny CA do izolowanych prób

Dla osobnego nowego projektu wybierz przed pobraniem `mode=lab-ca`. Po weryfikacji i przygotowaniu katalogów użyj `bash setup.sh --with-ca pull`, następnie `bash setup.sh --with-ca new`. Potwierdź wybór w kreatorze. Obie usługi CA korzystają z oficjalnego, niezależnego obrazu Docker Hub `smallstep/step-ca:0.31.0` przypiętego sumą indeksu. Ze względu na nierozwiązane ostrzeżenia skanera używaj go tylko w izolowanym laboratorium. Step UI nie pakuje ani nie podpisuje CA. Zabezpiecz osobno [wolumen klucza głównego](operations.md#root-key-escrow).

## Ponowny start

Zachowaj tę samą ścieżkę, projekt, UID i GID, .env, ukryte pliki, dane, wolumeny i CA. Zatrzymaj usługi przez `bash setup.sh stop`.

W wariancie **lab-ca z HTTP** zatrzyma się również CA. W tym samym katalogu i projekcie Compose, z tymi samymi plikami, wykonaj `docker compose start step-ca`. Poczekaj, aż `docker compose ps step-ca` pokaże stan healthy. Panel ma pozostać zatrzymany. Przy braku kontenera lub danych przerwij i sprawdź [procedurę po down lub utracie danych](operations.md). Nie twórz nowego CA.

Gdy dotychczasowy CA jest dostępny, przy zatrzymanym panelu wykonaj `bash setup.sh doctor`, potem `bash setup.sh up`. Nie powtarzaj new. Nie usuwaj rezerwacji po przerwanym starcie.

## Migracja i praca offline

Przy przejściu z 3.x zatrzymaj zapisy, sprawdź kopię zapasową i wykonaj [doctor i migrate na osobnych kopiach](migration.md). Nie uruchamiaj starszej wersji na zmienionej bazie. Archiwa internetowe nie zawierają obrazów. Ponowny start z zachowanego magazynu obrazów podlega ograniczeniom CA i TLS. [Próba nośnika offline](distribution.md) ma osobne klucze testowe. Nie służą do potwierdzania wydania. Windows wymaga dalszej próby na rzeczywistym hoście.

## HTTPS i odnowienie

Po zatrzymaniu uruchom `bash setup.sh --https configure`. Wybierz localhost, port 8443 i jawnie step-ca. Skopiuj publiczny korzeń poleceniem `docker compose cp step-ui:/managed/leaf/root.crt ./root.crt`. Porównaj wynik `openssl x509 -in root.crt -noout -fingerprint -sha256` z zaufanym odciskiem CA. Zaufaj mu tylko w profilu testowym. Sprawdź `curl --cacert root.crt https://localhost:8443/readyz`. Wejdź na https://localhost:8443. W ustawieniach HTTPS zmień okres ważności na dozwoloną wartość. Sprawdź nowy numer seryjny w przeglądarce po ponownym połączeniu. Domyślna krzywa to P-384. ML-DSA-65 wymaga zgodnego klienta TLS 1.3, obsługa w przeglądarkach jest ograniczona.

Gdy wystawca nie odpowiada, ważna zapisana para i potwierdzony korzeń pozwalają się zalogować. Sprawdź komunikat w ustawieniach oraz pole ca_available pod /health. /readyz informuje o gotowości panelu. Odnowienie wymaga powrotu CA. Jeżeli podczas postoju wygasł wyłącznie certyfikat serwera, po sprawdzeniu tożsamości dostępnego CA uruchom ponownie panel. Zachowaj wszystkie pliki. Po utracie odpowiedzi podpisu pozostaw site.pem.pending i zatrzymaj zmiany. Porównaj dziennik CA z czasem żądania i numerem seryjnym. Nie powtarzaj podpisu ani nie usuwaj blokady bez uzgodnienia wyniku.

Tryb files czyta tls/cert.pem z łańcuchem i tls/privkey.pem z kluczem bez hasła. Ogranicz jego prawa do użytkownika aplikacji. Inne nazwy względne ustaw razem w STEP_UI_TLS_CERT_FILE i STEP_UI_TLS_KEY_FILE. Wymień oba pliki. Błędna para zachowuje poprzedni certyfikat do wygaśnięcia. Tryb auto preferuje komplet plików. Bez nich pierwszy automatyczny podpis jest dostępny tylko lokalnie. W LAN wybierz jawnie step-ca albo dostarcz parę. Utrata wybranej pary blokuje ponowny start. Aby świadomie przejść na wystawianie przez CA, zatrzymaj panel, zachowaj kopię i wybierz jawnie step-ca w `bash setup.sh --https configure` przy dostępnym CA.

Za własnym proxy wybierz off i prywatną sieć. W nadpisaniu Compose ustaw `services: {step-ui: {ports: !reset []}}`, dołącz proxy do tej sieci i kieruj wszystkie ścieżki na step-ui:8080. Ustaw STEP_UI_ORIGIN na publiczny adres HTTPS z portem. Callback OIDC kończy się /api/auth/oidc/callback.
