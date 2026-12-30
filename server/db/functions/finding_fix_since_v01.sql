CREATE OR REPLACE FUNCTION finding_fix_since()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  -- When the finding entered Fix available (bucket 1), and NULL while it is not in it (SLA-POLICY #551, ADR 0051): the
  -- time its deadline counts from, stored whether or not there is a policy. A fix that moves to another version, or from
  -- "install the new kernel" to "reboot", keeps it. Called by triggers whose WHEN clause lets only a move through.
  NEW.fix_since := CASE WHEN NEW.bucket = 1 THEN NEW.updated_at END;
  RETURN NEW;
END;
$$;
