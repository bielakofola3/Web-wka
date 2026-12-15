# MycoForum – Cyberbezpieczne Forum dla Pasjonatów Grzybów

Bezpieczne forum internetowe dla miłośników grzybów, zbudowane z naciskiem na bezpieczeństwo aplikacji webowych zgodnie z OWASP ASVS 5.0, CIS Benchmarks oraz wymaganiami przedmiotu *Bezpieczeństwo serwerów i aplikacji Web*.

## Opis

Aplikacja umożliwia:
- Rejestrację i logowanie użytkowników
- Tworzenie, edycję i usuwanie postów oraz komentarzy (tylko własnych)
- Bezpieczne przechowywanie haseł (Argon2id)
- Sesje z bezpiecznymi ciasteczkami
- Ochronę przed CSRF, XSS, SQLi
- Nagłówki bezpieczeństwa
- Rate limiting przy logowaniu

## Architektura

```mermaid
graph TD
    U[Użytkownik] -->|HTTPS| LB[Load Balancer / Reverse Proxy]
    LB -->|HTTPS| APP[FastAPI App]
    APP -->|TLS| DB[(PostgreSQL)]
    APP -->|Logs| LOGS[Centralne logi]
    CI[GitHub Actions] -->|Deploy| CLOUD[Chmura publiczna]
```

- **Frontend**: Jinja2 templates (SSR) – łatwiejsza kontrola XSS
- **Backend**: FastAPI + Starlette
- **Baza**: PostgreSQL (osobno, niedostępna z internetu)
- **Auth**: Sesje serwerowe + Argon2id
- **Deploy**: Docker + GitHub Actions

Przy uruchomieniu za reverse proxy ustaw `FORWARDED_ALLOW_IPS` na adres lub CIDR zaufanego proxy (Uvicorn domyślnie ufa tylko loopbackowi). Nie ustawiaj `*`, jeśli aplikacja jest osiągalna spoza proxy. Uvicorn wtedy bezpiecznie wyznacza adres klienta z nagłówków forwardowanych; aplikacja nie ufa im samodzielnie.

Zdarzenia bezpieczeństwa są zapisywane w `logs/security.log` (JSON Lines), a także wypisywane na standardowe wyjście. Plik rotuje po 10 MiB i zachowuje pięć kopii; ma uprawnienia `0600`. Ścieżkę można zmienić zmienną `SECURITY_LOG_FILE`. Katalog `logs/` jest ignorowany przez Git.

Sesja wymaga ponownego logowania po 15 minutach bezczynności (`SESSION_IDLE_TIMEOUT_SECONDS`) albo po maksymalnie godzinie od logowania (`SESSION_MAX_AGE_SECONDS`), także gdy użytkownik pozostaje aktywny. Domyślne wartości można nadpisać zmiennymi środowiskowymi.

## MFA

Użytkownik może aktywować TOTP w ustawieniach konta (`/account/security`) lub dodać passkey. Po włączeniu MFA logowanie wymaga najpierw hasła, a potem skonfigurowanego czynnika. Pierwszy czynnik generuje jednorazowe kody odzyskiwania; należy zapisać je poza urządzeniem, bo wyświetlają się tylko raz. Kody można później odnowić po ponownym podaniu hasła i istniejącego MFA. Weryfikacja MFA jest ograniczona licznikiem prób i 5-minutowym czasem na dokończenie logowania.

Sekret TOTP jest szyfrowany kluczem pochodnym z `SECRET_KEY`. Dla produkcji zalecany jest osobny `MFA_ENCRYPTION_KEY`, generowany poleceniem `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`; trzeba zachować go w menedżerze sekretów, bo jego utrata uniemożliwi odszyfrowanie sekretów TOTP. Dla passkeyów ustaw dokładnie `WEBAUTHN_RP_ID` (host bez portu) i `WEBAUTHN_ORIGIN` (pełny origin HTTPS, np. `https://forum.example.com`). Lokalnie wartości domyślne są `localhost` i `http://localhost:8000`; otwieraj stronę przez `localhost`, nie `127.0.0.1`. Przeglądarki wymagają HTTPS dla passkeyów poza `localhost`.

## Decyzje bezpieczeństwa

| Wymaganie | Implementacja |
|-----------|---------------|
| W-02 Hasła Argon2id | `passlib` z Argon2id (m=65536, t=3, p=4 lub zgodnie z OWASP) |
| W-04 Ciasteczka sesji | Secure, HttpOnly, SameSite=Lax |
| W-05 Nowa sesja / unieważnienie | SessionMiddleware + czyszczenie przy logout |
| W-06 CSRF | Losowy token powiązany z sesją, wymagany w każdym formularzu POST |
| W-08 XSS | Auto-escaping Jinja2 + CSP |
| W-09 SQLi | SQLAlchemy ORM / parametryzowane |
| W-11 HTTPS | Reverse proxy / LB z certyfikatem |
| W-12 Sekrety | Zmienne środowiskowe / secret manager, nigdy w repo |
| W-16 Nagłówki | Middleware z HSTS, X-Content-Type-Options, CSP, Referrer-Policy |
| W-29 Rate limiting | slowapi na /login |
| W-30 Logi bezpieczeństwa | Structured logging logowań i odmów |

## Jak uruchomić lokalnie

```bash
cd mycoforum
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
# Ustaw DATABASE_URL i SECRET_KEY w .env
uvicorn app.main:app --reload
```

## Użycie AI

Projekt został stworzony z pomocą AI. Cały kod został zweryfikowany przez zespół pod kątem bezpieczeństwa i wymagań przedmiotu. Odpowiadamy za każdą linię.


## Repo publiczne

Branch protection, CodeQL, secret scanning włączone na GitHubie.

Pipeline zawiera DAST OWASP ZAP i końcowy check `Security deployment gate`, który kończy się niepowodzeniem, jeśli testy, SAST, audyt zależności lub DAST nie przejdą. Aby blokować merge do `main`, ustaw ten check jako wymagany w branch protection/ruleset. Repo nie zawiera obecnie joba wdrożeniowego; każdy dodany później job deploy musi zależeć od `security-gate` przez `needs: security-gate`.

## 8. Podział pracy

| Osoba | Zakres |
|---|---|
| Maciej Majchrzak, Michał Pawlik | Kod aplikacji, uwierzytelnianie, sesje, CSRF, MFA, upload, logi bezpieczeństwa, testy, workflow CI (testy, Semgrep, audyt zależności, ZAP), ustawienia repozytorium (ochrona gałęzi, skanowanie sekretów) |
| Paweł Giebel | Serwer i sieć (Azure, NSG, ufw), domena i HTTPS, nginx i load balancer, baza (konto z minimalnymi uprawnieniami, TLS), Docker Compose, automatyczny deploy, skany bezpieczeństwa |
