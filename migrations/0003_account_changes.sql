-- Änderungen an Konten und Gruppen (AD-35, AD-47); dieselben Regeln wie in der Outbox von iam.

ALTER TABLE audit.events
    DROP CONSTRAINT events_kind_check,
    ADD CONSTRAINT events_kind_check CHECK (
        kind IN ('bootstrap', 'passkey_registered', 'signed_in', 'signed_out', 'action_denied',
                 'account_created', 'setup_link_issued', 'role_changed', 'status_changed',
                 'group_created', 'group_member_added', 'group_member_removed')
    ),
    -- Das betroffene Konto; `account_id` ist das handelnde.
    ADD COLUMN target_account_id uuid,
    ADD CONSTRAINT events_target_check CHECK (
        (kind IN ('account_created', 'setup_link_issued', 'role_changed', 'status_changed',
                  'group_member_added', 'group_member_removed'))
        = (target_account_id IS NOT NULL)
    ),
    ADD COLUMN group_id uuid,
    ADD CONSTRAINT events_group_check CHECK (
        (kind IN ('group_created', 'group_member_added', 'group_member_removed'))
        = (group_id IS NOT NULL)
    ),
    -- Neue Rolle oder neuer Status, nie ein Name (AD-44).
    ADD COLUMN new_value text,
    ADD CONSTRAINT events_new_value_check CHECK (
        CASE
            WHEN kind IN ('account_created', 'role_changed')
                THEN new_value IS NOT NULL AND new_value IN ('viewer', 'editor', 'admin')
            WHEN kind = 'status_changed'
                THEN new_value IS NOT NULL AND new_value IN ('active', 'disabled', 'locked')
            ELSE new_value IS NULL
        END
    );
