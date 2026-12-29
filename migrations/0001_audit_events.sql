-- Audit-Log (AD-35). Nur IDs, Art und Zeit (AD-44).

-- Die Laufzeitrolle prüft die Mindestversion des Schemas (AD-28).
GRANT SELECT ON TABLE audit._sqlx_migrations TO api_app;

CREATE TABLE audit.events (
    -- Vergeben von iam; ein erneut geliefertes Ereignis fällt daran auf (AD-15).
    id uuid PRIMARY KEY,
    kind text NOT NULL
        CHECK (kind IN ('bootstrap', 'passkey_registered', 'signed_in', 'signed_out')),
    -- Ohne Fremdschlüssel: Konten gehören iam (AD-5).
    account_id uuid NOT NULL,
    -- Leer, wenn keine Anfrage der Auslöser war.
    request_id uuid,
    -- Zeit der Änderung in iam, nicht des Abholens.
    occurred_at timestamptz NOT NULL
);

-- Nur anfügen: Der Service kann Einträge weder lesen, ändern noch löschen.
GRANT INSERT ON audit.events TO api_app;
