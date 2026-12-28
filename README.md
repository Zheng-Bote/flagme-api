# flagme-api

Teil von [FlagMe - The Geo Gallery](https://github.com/Zheng-Bote/flag-me_gallery).

Öffentliche HTTP-Schnittstelle. Health, Passkey-Einrichtung, Anmeldung, Abmeldung und das angemeldete Konto; der Vertrag steht in `contracts/openapi/api.yaml` im Haupt-Repo.

`flagme-api <einstellungen.json>` lauscht auf einem Unix-Socket, unter macOS zusätzlich auf `127.0.0.1` für den Angular-Dev-Server. Einrichten und Starten: `deploy/` im Haupt-Repo.
