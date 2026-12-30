-- „Aktion abgewiesen“ mit der fehlenden Berechtigung (AD-10, AD-35).

ALTER TABLE audit.events
    DROP CONSTRAINT events_kind_check,
    ADD CONSTRAINT events_kind_check CHECK (
        kind IN ('bootstrap', 'passkey_registered', 'signed_in', 'signed_out', 'action_denied')
    ),
    -- Bei allen anderen Arten leer.
    ADD COLUMN permission text,
    ADD CONSTRAINT events_permission_check
        CHECK ((kind = 'action_denied') = (permission IS NOT NULL));
