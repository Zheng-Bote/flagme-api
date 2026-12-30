-- „Faktoren zurückgesetzt“ (AD-35), wie in der Outbox von iam.

ALTER TABLE audit.events
    DROP CONSTRAINT events_kind_check,
    ADD CONSTRAINT events_kind_check CHECK (
        kind IN ('bootstrap', 'passkey_registered', 'signed_in', 'signed_out', 'action_denied',
                 'account_created', 'setup_link_issued', 'role_changed', 'status_changed',
                 'group_created', 'group_member_added', 'group_member_removed',
                 'totp_registered', 'factors_reset')
    ),
    DROP CONSTRAINT events_target_check,
    ADD CONSTRAINT events_target_check CHECK (
        (kind IN ('account_created', 'setup_link_issued', 'role_changed', 'status_changed',
                  'group_member_added', 'group_member_removed', 'factors_reset'))
        = (target_account_id IS NOT NULL)
    );
