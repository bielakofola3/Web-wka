# Decyzje bezpieczeństwa – MycoForum

## Hasła (W-02, W-14, W-15)
- Argon2id z parametrami: memory_cost=65536, time_cost=3, parallelism=4
- Minimalna długość 8 znaków, odrzucanie popularnych haseł
- Zmiana hasła wymaga podania starego hasła; nowe jest walidowane i zapisywane jako hash Argon2id

## Sesje (W-04, W-05)
- SessionMiddleware z cookie: Secure, HttpOnly, SameSite=Lax
- Nowa sesja przy logowaniu (`session.clear()`)
- Wylogowanie czyści sesję po stronie serwera
- Bezczynna sesja wygasa po 15 minutach, a sesja maksymalnie po 1 godzinie; po wygaśnięciu dostęp do chronionej funkcji wymaga ponownego logowania hasłem (`SESSION_IDLE_TIMEOUT_SECONDS`, `SESSION_MAX_AGE_SECONDS`)

## Ochrona logowania
- Limit 5 błędnych prób dla znormalizowanej nazwy użytkownika w ciągu 15 minut; kolejne próby są blokowane na 15 minut
- Licznik obejmuje także nazwy użytkowników, które nie istnieją, i jest przechowywany w bazie, więc działa wspólnie dla instancji aplikacji
- Udane logowanie czyści licznik; obowiązuje też osobny limit IP `5/minute`

## MFA
- MFA jest opcjonalne per użytkownik; po konfiguracji logowanie nie ustanawia sesji przed weryfikacją drugiego czynnika
- TOTP jest weryfikowane z tolerancją jednego kroku zegara i odrzuca ponowne użycie licznika
- Sekret TOTP jest szyfrowany Fernetem; użyj osobnego `MFA_ENCRYPTION_KEY` w produkcji i przechowuj go poza bazą
- Passkeys są weryfikowane biblioteką WebAuthn z challenge jednorazowym, 5-minutowym TTL, sprawdzeniem origin/RP ID i wymaganym user verification
- Kody odzyskiwania są losowe, jednorazowe i w bazie przechowywane wyłącznie jako SHA-256
- Dodawanie i usuwanie czynnika wymaga ponownego podania hasła; usunięcie wymaga także kodu TOTP/recovery
- Weryfikacja MFA współdzieli licznik blokady logowania, a challenge/passkey endpointy mają limity żądań
- Stan oczekujący na MFA wygasa po 5 minutach; wyzwania WebAuthn są jednorazowe i ich zużycie jest atomowe
- Recovery codes można odnowić po ponownym potwierdzeniu hasła i istniejącego MFA
- Ustaw `WEBAUTHN_RP_ID` i `WEBAUTHN_ORIGIN` zgodnie z publicznym originem; WebAuthn wymaga HTTPS poza localhost

## CSRF (W-06)
- Losowy token CSRF przechowywany w sesji i dodany do każdego formularza POST
- Porównanie tokenu przed wykonaniem operacji zmieniającej stan
- Operacje zmieniające dane tylko przez POST

## Autoryzacja (W-07)
- Sprawdzanie `author_id == current_user.id` przed edycją/usunięciem
- Brak domyślnych kont

## XSS (W-08)
- Jinja2 auto-escaping + jawne `|e` na treściach użytkowników
- CSP bez unsafe-inline dla skryptów (style dozwolone tymczasowo)

## SQLi (W-09)
- Wyłącznie SQLAlchemy ORM

## Walidacja (W-10)
- Form validation + długości pól + strip()

## Infrastruktura
- Baza oddzielona, połączenie TLS w produkcji
- Load balancer przed aplikacją
- Tylko 80/443 z internetu
- Sekrety w secret managerze / GitHub Secrets
- FastAPI uruchamiane z `debug=False`; nieobsłużone wyjątki zwracają ogólny HTTP 500, a szczegóły są zapisywane wyłącznie w logach serwera
- Ścieżki `/.git` zwracają HTTP 404, a `.git` jest wykluczone z kontekstu budowania Dockera przez `.dockerignore`
- Hasła i tokeny są przesyłane w treści żądań POST; żądania z typowymi nazwami parametrów sekretów w query stringu są odrzucane kodem HTTP 400

## CI/CD (W-21, W-24–W-28)
- Testy przy każdym PR
- Semgrep SAST
- OWASP ZAP DAST uruchamiany przeciw aplikacji testowej
- `Security deployment gate` wymaga powodzenia testów, SAST, audytu zależności i DAST; ustaw jako required status check na `main`, a przyszłe joby deploy uzależnij od `security-gate`
- Dependabot / pip-audit
- Secret scanning
- Deploy z pipeline po merge (do skonfigurowania)

## Logi (W-30)
- Ustrukturyzowane zdarzenia JSON dla udanych, nieudanych i blokowanych logowań, wylogowań, zmian haseł oraz odmów HTTP 401/403
- Każde zdarzenie zawiera czas UTC, nazwę użytkownika (lub `null` dla anonimowego żądania) i adres klienta widziany przez serwer
- Hasła, tokeny CSRF i wartości z treści żądań nie są zapisywane
- Logi zdarzeń trafiają do `logs/security.log` oraz na standardowe wyjście; plik rotuje po 10 MiB, zachowuje pięć kopii i ma uprawnienia `0600` (`SECURITY_LOG_FILE` zmienia ścieżkę)
- Za reverse proxy Uvicorn musi ufać wyłącznie konkretnym adresom proxy skonfigurowanym przez `FORWARDED_ALLOW_IPS`; proxy powinno nadpisywać przekazywane nagłówki, a port aplikacji nie może być dostępny z pominięciem proxy
