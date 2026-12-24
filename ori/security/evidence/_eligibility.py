# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""What may be handed to the courier, per outbound evidence route.

Each fragment is the WHERE condition one route's listing selects by and its
handoff record updates by, so the two can never disagree.
"""

from __future__ import annotations

# A copy sealed under another device identity: its bytes name one, and no
# obligation of this device holds its digest. Beside such an obligation the
# name is damage, which the drain reads and records as a fault.
FOREIGN_COPY = """
    COALESCE(
        CASE WHEN json_valid(b.artifact_json)
             THEN json_type(b.artifact_json, '$.device_id') = 'text'
              AND json_extract(b.artifact_json, '$.device_id') <> :device
        END, 0)
    AND NOT EXISTS (
        SELECT 1 FROM evidence_registration_obligation AS o
         WHERE o.artifact_digest = b.artifact_digest AND o.device_id = :device
    )
"""

# What may be handed to the courier, per route. Each listing selects by its
# fragment and each handoff record updates only where it still holds, in one
# statement, so a row a disposition, fault, retirement or custody has removed
# since it was read is never recorded as handed off, and the publisher sends
# only what was recorded. Named parameters: `:device`, `:open`, `:unheld`.
COPY_CARRIABLE = f"""
    b.retired_at_ms IS NULL AND b.withdrawn_at_ms IS NULL
    AND NOT EXISTS (
        SELECT 1 FROM evidence_artifact_fault AS f
         WHERE f.holder = 'outbox' AND f.holder_id = b.id
    )
    AND NOT ({FOREIGN_COPY})
    AND NOT EXISTS (
        SELECT 1 FROM evidence_offer_stop AS s
         WHERE s.device_id = CASE WHEN json_valid(b.artifact_json)
               THEN json_extract(b.artifact_json, '$.device_id') END
           AND (s.scope = 'identity'
                OR s.anchor_epoch_id = CASE
                   WHEN json_valid(b.artifact_json)
                   THEN json_extract(b.artifact_json, '$.anchor_epoch_id')
                   END)
    )
    AND NOT EXISTS (
        SELECT 1 FROM evidence_registration_obligation AS o
         WHERE o.artifact_digest = b.artifact_digest
           AND o.suspended_at_ms IS NOT NULL
    )
"""
# An obligation waits only for a copy the outbox will still carry.
OBLIGATION_OFFERABLE = f"""
    o.state = :open
    AND o.device_id = :device
    AND o.suspended_at_ms IS NULL
    AND NOT EXISTS (
        SELECT 1 FROM evidence_artifact_fault AS f
         WHERE f.holder = 'obligation' AND f.holder_id = o.id
    )
    AND NOT EXISTS (
        SELECT 1 FROM evidence_outbox AS b
         WHERE b.artifact_digest = o.artifact_digest
           AND ({COPY_CARRIABLE})
    )
    AND NOT EXISTS (
        SELECT 1 FROM evidence_offer_stop AS s
         WHERE s.device_id = o.device_id
           AND (s.scope = 'identity' OR s.anchor_epoch_id = o.anchor_epoch_id)
    )
"""
ENVELOPE_CARRIABLE = """
    l.custody_state = :unheld
    AND NOT EXISTS (
        SELECT 1 FROM evidence_artifact_fault AS f
         WHERE f.holder = 'envelope' AND f.holder_id = l.local_seq
    )
    AND NOT EXISTS (
        SELECT 1 FROM evidence_offer_stop AS s
         WHERE s.device_id = l.device_id
           AND (s.scope = 'identity' OR s.anchor_epoch_id = l.anchor_epoch_id)
    )
"""

# Count, bytes and earliest entry into stopped custody for this identity
# (runtime-health/v3 `stopped_local_*`): its retained artifacts a durable stop
# covers. An outbox copy leaves only on a queued retirement, which needs a
# handoff recorded before the stop; withdrawn and refused copies keep counting.
# A registration's copy is counted under its obligation's identity and epoch, so
# damage to the copy's bytes does not hide it.
STOPPED_LOCAL = """
WITH copies (size, created_at_ms, device_id, anchor_epoch_id) AS (
    SELECT length(CAST(b.artifact_json AS BLOB)), b.created_at_ms,
           COALESCE(o.device_id, CASE WHEN json_valid(b.artifact_json)
               THEN json_extract(b.artifact_json, '$.device_id') END),
           COALESCE(o.anchor_epoch_id, CASE WHEN json_valid(b.artifact_json)
               THEN json_extract(b.artifact_json, '$.anchor_epoch_id') END)
      FROM evidence_outbox AS b
      LEFT JOIN evidence_registration_obligation AS o
        ON o.artifact_digest = b.artifact_digest
     WHERE b.retired_at_ms IS NULL OR b.retire_outcome IS NOT 'queued'
), stopped (size, since) AS (
    SELECT length(CAST(l.envelope_json AS BLOB)),
           MAX(l.sealed_at_ms, (
               SELECT MIN(s.stopped_at_ms) FROM evidence_offer_stop AS s
                WHERE s.device_id = l.device_id
                  AND (s.scope = 'identity'
                       OR s.anchor_epoch_id = l.anchor_epoch_id)))
      FROM evidence_delivery_ledger AS l
     WHERE l.custody_state = 'none'
       AND l.device_id = :device
       AND EXISTS (
           SELECT 1 FROM evidence_offer_stop AS s
            WHERE s.device_id = l.device_id
              AND (s.scope = 'identity'
                   OR s.anchor_epoch_id = l.anchor_epoch_id)
       )
    UNION ALL
    SELECT c.size,
           MAX(c.created_at_ms, (
               SELECT MIN(s.stopped_at_ms) FROM evidence_offer_stop AS s
                WHERE s.device_id = c.device_id
                  AND (s.scope = 'identity'
                       OR s.anchor_epoch_id = c.anchor_epoch_id)))
      FROM copies AS c
     WHERE c.device_id = :device
       AND EXISTS (
           SELECT 1 FROM evidence_offer_stop AS s
            WHERE s.device_id = c.device_id
              AND (s.scope = 'identity'
                   OR s.anchor_epoch_id = c.anchor_epoch_id)
       )
)
SELECT COUNT(*) AS n, COALESCE(SUM(size), 0) AS size, MIN(since) AS since
  FROM stopped
"""
