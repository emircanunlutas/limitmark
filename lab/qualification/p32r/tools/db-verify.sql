-- Run after the writer has stopped, against a fresh disposable lab database.
-- Only synthetic UUIDs, tags, settings and counts are returned. No query logs or customer payloads.
\set ON_ERROR_STOP on
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SELECT json_build_object(
  'kind', 'snapshot',
  'at', transaction_timestamp(),
  'serverVersion', current_setting('server_version'),
  'fsync', current_setting('fsync'),
  'walSyncMethod', current_setting('wal_sync_method'),
  'fullPageWrites', current_setting('full_page_writes'),
  'databaseDefaultSynchronousCommit', current_setting('synchronous_commit'),
  'inquiries', (SELECT count(*) FROM inquiries),
  'events', (SELECT count(*) FROM inquiry_events),
  'outbox', (SELECT count(*) FROM notification_outbox),
  'pendingOutbox', (SELECT count(*) FROM notification_outbox WHERE status = 'pending'),
  'missingAttribution', (SELECT count(*) FROM inquiries i WHERE NOT EXISTS (
      SELECT 1 FROM inquiry_events e WHERE e.inquiry_id = i.id AND e.event_type = 'inquiry_received'
        AND e.actor_type = 'system' AND e.metadata ? 'protectedInquiryV1'))
);
SELECT json_build_object(
  'kind', 'attribution',
  'inquiryRef', 'inquiry.' || e.inquiry_id::text,
  'auditEventRef', 'inquiry-event.' || e.id::text,
  'runId', e.metadata #>> '{protectedInquiryV1,runId}',
  'boundaryTag', e.metadata #>> '{protectedInquiryV1,boundaryTag}',
  'pending', (SELECT count(*) FROM notification_outbox n WHERE n.inquiry_id = e.inquiry_id AND n.status = 'pending'),
  'outbox', (SELECT count(*) FROM notification_outbox n WHERE n.inquiry_id = e.inquiry_id)
)
FROM inquiry_events e
WHERE e.event_type = 'inquiry_received' AND e.actor_type = 'system' AND e.metadata ? 'protectedInquiryV1'
ORDER BY e.inquiry_id, e.id;
COMMIT;
