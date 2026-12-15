# Infrastruktura i wdrożenie – MycoForum

Dokument opisuje, jak działa środowisko produkcyjne aplikacji, jakie decyzje bezpieczeństwa podjęto po stronie infrastruktury i czym to potwierdzono. Opisuje stan faktyczny; elementy niezrealizowane są wymienione w sekcji „Znane ograniczenia”.

- Adres produkcyjny: https://mycoforum-pw.online
- Dokumentacja aplikacji (kod, MFA, sesje, logi): [README.md](../README.md) oraz [security-decisions.md](security-decisions.md)

## 1. Przegląd

Aplikacja działa na jednej maszynie wirtualnej w Azure (Ubuntu 24.04 LTS). Ruch z internetu przyjmuje nginx, który kończy TLS i rozkłada żądania na dwie instancje aplikacji uruchomione w Dockerze. Baza PostgreSQL działa w osobnym kontenerze w sieci wewnętrznej i nie ma żadnego opublikowanego portu. Wdrożenie odbywa się automatycznie z GitHub Actions po merge do main.

## 2. Diagram architektury

```mermaid
flowchart LR
    U["Użytkownik"] -->|"HTTPS 443, TLS 1.2 i 1.3"| N

    subgraph VM["Azure VM mycoforum, Ubuntu 24.04. NSG i ufw: 80 i 443 z internetu, 22 tylko z dozwolonych IP"]
        N["nginx: TLS, reverse proxy, load balancer"]
        subgraph DC["Docker Compose, sieć backend"]
            A1["app :8000, FastAPI, użytkownik nie-root"]
            A2["app2 :8001, FastAPI, użytkownik nie-root"]
            DB[("PostgreSQL 16, TLS verify-full, bez opublikowanego portu")]
        end
        N -->|"HTTP, tylko 127.0.0.1"| A1
        N -->|"HTTP, tylko 127.0.0.1"| A2
        A1 -->|"TLS"| DB
        A2 -->|"TLS"| DB
    end

    GH["GitHub Actions: Deploy"] -->|"OIDC i az vm run-command, bez SSH"| VM
```
## 3. Komponenty

| Komponent | Opis |
|---|---|
| Maszyna wirtualna | Azure, Ubuntu 24.04 LTS, rozmiar Standard B2ats v2, stały publiczny adres IP; grupa zasobów mycoforum_group |
| Domena i DNS | mycoforum-pw.online, rekordy A dla domeny i www wskazują na adres maszyny |
| nginx 1.24 | Terminacja TLS (certyfikat Let's Encrypt, odnawiany przez certbota), przekierowanie HTTP na HTTPS (301), load balancer między app i app2, ukryta wersja serwera (server_tokens off) |
| Aplikacja | Obraz budowany z Dockerfile, dwie identyczne instancje (app na 127.0.0.1:8000, app2 na 127.0.0.1:8001), proces działa jako użytkownik myco (nie root) |
| Baza danych | PostgreSQL 16 w kontenerze db, dane w wolumenie pgdata, dostępna tylko z sieci backend |
| Wolumeny | pgdata (baza), uploads (zdjęcia z postów, wspólne dla obu instancji) |
| Konfiguracja w repo | docker-compose.yml, Dockerfile, infra/nginx/mycoforum.conf, db/create-app-role.sql, scripts/gen-db-certs.sh, .github/workflows/deploy.yml |

## 4. Decyzje bezpieczeństwa (infrastruktura)

| Wymaganie | Decyzja i realizacja |
|---|---|
| W-11 Domena i HTTPS | Publiczna domena, certyfikat Let's Encrypt, tylko TLS 1.2 i 1.3, HSTS (rok, includeSubDomains), przekierowanie HTTP na HTTPS. SSL Labs: A+ |
| W-12 Sekrety | Plik .env na serwerze (uprawnienia 0600) i środowiskowe sekrety GitHuba; niczego z tego nie ma w repozytorium. Certyfikaty i klucze bazy w katalogu certs/ (ignorowanym przez git i Dockera) |
| W-19 Baza osobno | Baza w osobnym kontenerze w sieci backend, bez sekcji ports, więc nie jest dostępna z internetu ani z hosta. Potwierdzone skanem nmap (5432 filtered) |
| W-20 Minimalne uprawnienia | Aplikacja łączy się kontem myco_app (bez uprawnień superużytkownika, tworzenia baz i ról). Ma tylko SELECT/INSERT/UPDATE/DELETE i używanie sekwencji. Zmiany struktury bazy wykonuje wyłącznie konto administratora. Skrypt: db/create-app-role.sql |
| W-22 Load balancer | nginx rozkłada ruch na dwie instancje; wyłączenie jednej nie przerywa działania (max_fails, fail_timeout, proxy_next_upstream) |
| W-23 TLS do bazy | Własne CA i certyfikat serwera bazy (CN db), aplikacja łączy się z sslmode=verify-full i weryfikuje certyfikat. Baza akceptuje połączenia sieciowe wyłącznie przez TLS (hostssl w pg_hba.conf), połączenie bez szyfrowania jest odrzucane |
| W-24 Automatyczny deploy | Workflow deploy.yml po merge do main loguje się do Azure przez OIDC (tożsamość zarządzana, bez haseł i kluczy) i wykonuje wdrożenie poleceniem az vm run-command. Rola tożsamości: Virtual Machine Contributor, tylko na grupie zasobów aplikacji. Środowisko GitHuba production dopuszcza wdrożenia wyłącznie z main |
| W-31 Hardening sieci | Z internetu dostępne tylko 80 i 443. SSH (22) ograniczone w NSG do wskazanych adresów IP, na hoście ufw z domyślnym deny incoming, logowanie SSH wyłącznie kluczem. Porty aplikacji (8000, 8001) nasłuchują tylko na 127.0.0.1 |
| W-32 Skany | nmap, sslscan, SSL Labs, nagłówki HTTP |


## 5. Wdrażanie

1. Zmiana trafia do main wyłącznie przez Pull Request z wymaganymi testami (ochrona gałęzi).
2. Push do main uruchamia .github/workflows/deploy.yml.
3. Workflow loguje się do Azure (OIDC), a na maszynie wykonuje: git fetch, git reset --hard <SHA> oraz docker compose up -d --build.
4. Workflow sprawdza, czy strona odpowiada kodem 200 (do 6 prób).

Wdrażany jest dokładnie ten commit, który uruchomił pipeline. Port SSH nie jest otwierany dla GitHub Actions.

## 6. Wyniki skanów i dowody

| Skan | Wynik |
|---|---|
| SSL Labs | Ocena A+, TLS 1.3, HSTS |
| sslscan | Włączone tylko TLS 1.2 i 1.3; SSLv2, SSLv3, TLS 1.0 i 1.1 wyłączone; szyfry AEAD (AES-GCM, ChaCha20); brak Heartbleed |
| nmap z dozwolonego IP | 22, 80 i 443 otwarte; 5432, 8000 i 8001 filtered |
| nmap z innej sieci | 22 filtered; 80 i 443 otwarte |
| Nagłówki HTTP | HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy; ciasteczko sesji z HttpOnly, SameSite=Lax i Secure; Server: nginx bez wersji |


## 7. Znane ograniczenia i zaakceptowane ryzyka

- *Jedna maszyna.* Dwie instancje aplikacji chronią przed awarią procesu, ale nie przed awarią maszyny.
- *Brak menedżera sekretów w chmurze.* Sekrety są w pliku .env na serwerze i w sekretach GitHuba.
- *Konfiguracja nginx nie jest jeszcze kopiowana przez pipeline.* Po zmianie infra/nginx/mycoforum.conf trzeba ją zastosować ręcznie (sekcja 8).
- *Wymuszenie TLS w bazie* (hostssl w pg_hba.conf) jest zapisane w wolumenie bazy, a nie w repozytorium; przy odtwarzaniu środowiska trzeba je powtórzyć.
- *Zmiany schematu bazy są ręczne.* Aplikacja tworzy brakujące tabele, ale nie dodaje kolumn do istniejących. Nowe kolumny wymagają ALTER TABLE kontem administratora przed wdrożeniem kodu.
- *Limit prób logowania na IP* jest liczony osobno w każdej instancji; blokada konta po błędnych próbach jest w bazie i działa wspólnie.
- *Logi bezpieczeństwa* zapisują się w kontenerach (osobno dla każdej instancji), bez centralnego zbierania.
- **FORWARDED_ALLOW_IPS=*.** Uvicorn ufa nagłówkom X-Forwarded-* od każdego nadawcy. Jest to akceptowalne, ponieważ porty aplikacji są związane z 127.0.0.1 i jedynym klientem jest nginx, który nadpisuje te nagłówki.
- *Klucz prywatny własnego CA bazy* (certs/ca.key) leży na serwerze. Certyfikaty są ważne rok.


