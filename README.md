# flagme-api

Teil von [FlagMe - The Geo Gallery](https://github.com/Zheng-Bote/flag-me_gallery).

Öffentliche HTTP-Schnittstelle. Health, Einrichtung von Passkey und TOTP, Anmeldung mit beiden, Abmeldung, das angemeldete Konto, Konten und Gruppen auflisten und ändern sowie verlorene Faktoren eines Kontos zurücksetzen; der Vertrag steht in `contracts/openapi/api.yaml` im Haupt-Repo.

- `flagme-api <einstellungen.json>` ist der Service. Er führt nie Migrationen aus.
- `flagme-api-migrate <einstellungen.json>` legt als eigener Schritt mit der Rolle `api_owner` das Schema `audit` an.

Die api lauscht auf einem Unix-Socket, unter macOS zusätzlich auf `127.0.0.1` für den Angular-Dev-Server. Einrichten und Starten: `deploy/` im Haupt-Repo.

Jede Anfrage hat 5 Sekunden, `/health` 2 Sekunden. Restzeit und `X-Request-ID` gehen an alle Services weiter; ist die Zeit abgelaufen, antwortet die api mit 503. Ablehnungen von iam übersetzt sie nach dem Grund in `ErrorInfo`, die Zuordnung steht in der Crate `flagme-contracts`.

Berechtigungen prüft die api nicht. Sie löst bei jeder Anfrage die Session zu einem `Principal` auf und reicht ihn weiter; ob er reicht, entscheidet der Service, dem die Daten gehören. Fehlt die Berechtigung, antwortet die api mit 403 `FORBIDDEN`. `/api/v1/me` nennt die Berechtigungen nur, damit die Oberfläche Unerlaubtes ausblenden kann. `hasTotp` sagt ihr, ob sie das Einrichten von TOTP anbieten soll. Weist iam dagegen die api selbst als Aufrufer ab, bleibt es bei 503.

## Schutz vor jedem Handler

Beide Prüfungen laufen, bevor ein Handler iam aufrufen kann.

- **CSRF:** Jede Methode außer GET und HEAD braucht den Header `X-CSRF-Token` mit demselben Wert wie das Cookie `__Host-flagme_csrf`, sonst folgt 403 `CSRF_TOKEN_INVALID`. `GET /api/v1/csrf` liefert das Token und setzt das Cookie, wenn noch kein gültiges da ist.
- **Rate Limit:** Darüber folgt 429 `RATE_LIMITED` mit `Retry-After`; so lange dauert es, bis alle Kontingente die Anfrage erlauben. Eine abgewiesene Anfrage zählt nicht. Eine Antwort `FORBIDDEN` zählt je Session zehnfach. Unter `/api/v1/accounts` und `/api/v1/groups` zählt jede Anfrage schon vorher zehnfach und bekommt neun davon mit einer anderen Antwort zurück; dort sind also höchstens 10 je Session gleichzeitig unterwegs.

| Kontingent | dauerhaft | auf einmal |
| --- | --- | --- |
| je IP, alle Anfragen | 10 pro Sekunde | 200 |
| je IP, `/api/v1/login/*` und `/api/v1/setup/*` zusammen, nur Änderungen mit gültigem CSRF-Token | 30 pro Minute | 30 |
| je Session | 5 pro Sekunde | 100 |

Als IP zählt nur der letzte Eintrag in `X-Forwarded-For`; ihn muss der Server vor der api anhängen. IPv6-Adressen zählen je /64, Anfragen ohne lesbare Adresse teilen ein Kontingent. Die Zähler liegen in Tabellen fester Größe im Speicher; ein Neustart setzt sie zurück.

Eine abgewiesene Anmeldung mit TOTP dauert mindestens 500 ms, damit die Zeit nicht verrät, ob es das Konto gibt.

## Audit-Log

Einziger Datenbestand der api ist das Schema `audit`. Jeder Eintrag enthält nur ID, Art, Konto-ID, Request-ID und Zeit, bei einer abgewiesenen Aktion auch die fehlende Berechtigung und bei einer Änderung an Konto oder Gruppe das betroffene Konto, die Gruppe und die neue Rolle oder den neuen Status, nie einen Namen. Der Service läuft mit der Rolle `api_app`; sie darf nur anfügen, nicht lesen, ändern oder löschen.

iam merkt Ereignisse mit der eigentlichen Änderung vor. Die api holt sie beim Start, nach jeder Einrichtung, An- und Abmeldung, Änderung an Konten oder Gruppen und abgewiesenen Aktion und sonst einmal je Minute ab, schreibt sie und quittiert. Ist `audit` nicht beschreibbar, bleiben sie in iam und kommen später nach; Anmeldungen laufen weiter, im Log der api steht eine Warnung. `/health` zeigt einen Rückstand nicht.

`tests/database.rs` prüft das gegen die Datenbank `flagme_test` und läuft nur über `deploy/dev/flagme test-db` im Haupt-Repo. `tests/browser_run.rs` vergleicht nach `deploy/dev/flagme e2e` die Einträge mit dem Ablauf im Browser.
