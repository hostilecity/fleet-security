CREATE OR REPLACE FUNCTION cis_exceptions_changed()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  -- An exception was made, suspended or ended (CIS-EXCEPTIONS #550): it is queued, and CisExceptionRecountJob recounts its
  -- hosts in batches after this commits. A tag can cover the whole fleet, and this transaction must not hold its rows.
  -- clock_timestamp(), so the job can tell that it was queued again while it worked.
  INSERT INTO cis_exception_recounts (cis_exception_id, queued_at) VALUES (NEW.id, clock_timestamp())
  ON CONFLICT (cis_exception_id) DO UPDATE SET queued_at = EXCLUDED.queued_at;
  RETURN NULL;
END;
$$;
