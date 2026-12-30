-- „TOTP eingerichtet“ (AD-35), wie in der Outbox von iam.

ALTER TABLE audit.events
    DROP CONSTRAINT events_kind_check,
    ADD CONSTRAINT events_kind_check CHECK (
        kind IN ('bootstrap', 'passkey_registered', 'signed_in', 'signed_out', 'action_denied',
                 'account_created', 'setup_link_issued', 'role_changed', 'status_changed',
                 'group_created', 'group_member_added', 'group_member_removed',
                 'totp_registered')
    );
