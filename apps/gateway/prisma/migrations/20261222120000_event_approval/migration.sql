-- Human approval of write statements (Telegram). A statement waiting for a
-- decision is 'pending'; a refused / expired / cancelled one ends as 'denied'.
ALTER TABLE gw_event
  ADD COLUMN approval     text,
  ADD COLUMN approved_by  text,
  ADD COLUMN approved_at  timestamptz;

ALTER TABLE gw_event DROP CONSTRAINT gw_event_status_check;
ALTER TABLE gw_event ADD CONSTRAINT gw_event_status_check
  CHECK (status IN ('pending', 'running', 'ok', 'error', 'aborted', 'interrupted', 'denied'));

ALTER TABLE gw_event ADD CONSTRAINT gw_event_approval_check
  CHECK (approval IS NULL OR approval IN
         ('pending', 'approved', 'session', 'denied', 'timeout', 'cancelled', 'unavailable'));
