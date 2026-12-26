# Step UI 4.0.0-dev na localhost

Tylko do prób z osobnym, testowym Step CA. Nie używaj danych ani kluczy produkcyjnych. Wskazania samego obrazu smallstep/step-ca:0.31.0 są rozliczane osobno i nie blokują Step UI.

## Sprawdzenie archiwum

Użyj pustego, prywatnego katalogu z plikami Step-UI-4.0.0-dev-external.tar.gz i SHA256SUMS. Katalog trusted z weryfikatorem i kluczami otrzymasz oddzielnie. Porównaj sumę jego wykazu z podaną przez przekazującego. Umieść trusted obok archiwum. Podpisy są lokalne i testowe. Przy błędzie przerwij próbę.

```sh
set -eu
(cd trusted && sha256sum --strict -c SHA256SUMS)
sha256sum --strict -c SHA256SUMS
test ! -e bundle
tar -xzf Step-UI-4.0.0-dev-external.tar.gz
bash trusted/verify bundle trusted/cosign.pub trusted/receipt.pub
case "$(docker version --format '{{.Server.Arch}}')" in
  amd64) cd bundle/amd64 ;;
  arm64) cd bundle/arm64 ;;
  *) exit 1 ;;
esac
```

## Pierwszy start

1. Na Linuksie AMD64 lub ARM64 przygotuj Docker Engine 29, Compose 5.8.1, Bash, Python 3.11+, jq, curl i OpenSSL. Powyższe polecenia sprawdzają podpisy i wybierają katalog platformy. Kontynuuj w tym samym terminalu.
2. Użyj nowego projektu. Poniższe polecenia zakładają wolny port 3000 i użytkownika o UID i GID 1000. Dla innych wartości ustaw STEP_UI_UID i STEP_UI_GID zgodnie z właścicielem katalogu danych.

   ```sh
   test -z "$(docker image ls -q "$(jq -r '.images.ui[0]' install/images.json)")" || exit 1
   docker load -i ui.tar
   proba=$(mktemp -d "$HOME/stepui-XXXXXXXX")
   cp -R install/. "$proba/"
   cd "$proba"
   pwd
   mkdir -m 700 data tls
   bash setup.sh new
   ```

3. Wpisz NEW. W katalogu `install` kreator obsługuje wyłącznie zewnętrzny CA. Wybierz dostęp lokalny i HTTP na porcie 3000. Podaj adres HTTPS osiągalny z kontenera, potwierdzony odcisk SHA-256 korzenia, nazwę i hasło wystawcy JWK. Utwórz administratora w terminalu. Otwórz http://localhost:3000 i zaloguj się.
4. Zatrzymaj panel poleceniem `bash setup.sh stop`. Dane zostają. Wznów go przez `bash setup.sh up`. Zachowaj ścieżkę wypisaną przez pwd, nazwę projektu i ukryte pliki. Chroń .env jak hasło.

## Wybór urzędu certyfikacji

Paczka dostarcza dwa katalogi. Wybierz jeden przed pierwszym startem.

- `install` — własny, zewnętrzny CA. Obraz producenta nie jest ani pobierany, ani uruchamiany. `setup.sh --with-ca` kończy się odmową.
- `install-ca` — oficjalny, niezależny obraz `smallstep/step-ca:0.31.0` z Docker Hub, przypięty sumą indeksu. Przy wyborze lokalnego CA instalator wypisuje pochodzenie i wersję obrazu oraz sprawdza indeks, platformę i zawartość. Obraz pobierz samodzielnie, także przed pracą offline. Step UI nie buduje ani nie podpisuje CA.

W obu wariantach dostarczone pliki Compose, skrypty i dane identyfikujące oczekiwany obraz są uwierzytelnione wykazem `files.json`. Zmiana któregokolwiek z nich zatrzymuje start.

W wariancie lokalnym prywatny klucz główny i jego osobne hasło pozostają w wolumenie `ca-root-key`, którego nie montuje ani działający CA, ani panel. Zabezpiecz i odzyskuj ten wolumen oddzielnie, zgodnie z [instrukcją](operations.md#root-key-escrow).

## HTTPS i odnowienie

Po zatrzymaniu uruchom `bash setup.sh --https configure`. Wybierz localhost, port 8443 i jawnie step-ca. Skopiuj publiczny korzeń poleceniem `docker compose cp step-ui:/managed/leaf/root.crt ./root.crt`. Porównaj wynik `openssl x509 -in root.crt -noout -fingerprint -sha256` z zaufanym odciskiem CA. Zaufaj mu tylko w profilu testowym. Sprawdź `curl --cacert root.crt https://localhost:8443/readyz`. Wejdź na https://localhost:8443. W ustawieniach HTTPS zmień okres ważności na dozwoloną wartość. Sprawdź nowy numer seryjny w przeglądarce po ponownym połączeniu. Domyślna krzywa to P-384. ML-DSA-65 wymaga zgodnego klienta TLS 1.3, obsługa w przeglądarkach jest ograniczona.

Gdy wystawca nie odpowiada, ważna zapisana para i potwierdzony korzeń pozwalają się zalogować. Sprawdź komunikat w ustawieniach oraz pole ca_available pod /health. /readyz informuje o gotowości panelu. Odnowienie wymaga powrotu CA. Jeżeli podczas postoju wygasł wyłącznie certyfikat serwera, po sprawdzeniu tożsamości dostępnego CA uruchom ponownie panel. Zachowaj wszystkie pliki. Po utracie odpowiedzi podpisu pozostaw site.pem.pending i zatrzymaj zmiany. Porównaj dziennik CA z czasem żądania i numerem seryjnym. Nie powtarzaj podpisu ani nie usuwaj blokady bez uzgodnienia wyniku.

Tryb files czyta tls/cert.pem z łańcuchem i tls/privkey.pem z kluczem bez hasła. Ogranicz jego prawa do użytkownika aplikacji. Inne nazwy względne ustaw razem w STEP_UI_TLS_CERT_FILE i STEP_UI_TLS_KEY_FILE. Wymień oba pliki. Błędna para zachowuje poprzedni certyfikat do wygaśnięcia. Tryb auto preferuje komplet plików. Bez nich pierwszy automatyczny podpis jest dostępny tylko lokalnie. W LAN wybierz jawnie step-ca albo dostarcz parę. Utrata wybranej pary blokuje ponowny start. Aby świadomie przejść na wystawianie przez CA, zatrzymaj panel, zachowaj kopię i wybierz jawnie step-ca w `bash setup.sh --https configure` przy dostępnym CA.

Za własnym proxy wybierz off i prywatną sieć. W nadpisaniu Compose ustaw `services: {step-ui: {ports: !reset []}}`, dołącz proxy do tej sieci i kieruj wszystkie ścieżki na step-ui:8080. Ustaw STEP_UI_ORIGIN na publiczny adres HTTPS z portem. Callback OIDC kończy się /api/auth/oidc/callback.

## Zmiana wersji i powrót

Zatrzymaj zapisy, zachowaj niezależną kopię danych, settings.key, konfiguracji i całego proxy-certs z mode, leaf/site.pem i leaf/root.crt. Sprawdź `bash setup.sh doctor` na zatrzymanej instalacji. Wymieniaj tylko panel według [procedury](distribution.md). Przy powrocie użyj pierwotnego images.json i jego niezależnie sprawdzonej sumy. Przy zmianach CA lub dostępu zatrzymaj powrót i uzgodnij historię. Migrację z 3.x wykonuj wyłącznie na kopiach według [instrukcji](migration.md). Nie cofaj CA. Windows wymaga dalszej próby na rzeczywistym hoście.
