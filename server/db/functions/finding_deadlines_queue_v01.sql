CREATE OR REPLACE FUNCTION finding_deadlines_queue()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  -- Notes the hosts whose deadlines a change can move (SLA-POLICY #551, ADR 0051), for DeadlineJob. Without a policy in
  -- force it reads one row and does nothing. It only appends: a row is seen when the change commits, so the job never works
  -- on a host before its change can be read, and no transaction waits for another here.
  --
  -- The queries over a transition table run through EXECUTE, planned for the rows this statement changed, as in
  -- host_compliance_summaries_changed (#224).
  IF NOT COALESCE((SELECT p.active FROM deadline_policies p ORDER BY p.id DESC LIMIT 1), false) THEN
    RETURN NULL;
  END IF;

  -- hosts (row; the WHEN clause: its tags changed, or it was retired).
  IF TG_TABLE_NAME = 'hosts' THEN
    INSERT INTO deadline_queue (host_id) VALUES (NEW.id);

  -- advisories (statement): a new severity moves the deadline of every finding with a fix for it.
  ELSIF TG_TABLE_NAME = 'advisories' THEN
    EXECUTE $q$
      INSERT INTO deadline_queue (host_id)
      SELECT DISTINCT f.host_id
        FROM old_rows o JOIN new_rows n ON n.id = o.id JOIN vulnerability_findings f ON f.advisory_id = n.id
       WHERE o.severity <> n.severity AND f.bucket = 1
    $q$;

  -- vulnerability_findings (statement): one entered or left Fix available, or its known exploited flag changed in it.
  ELSIF TG_OP = 'INSERT' THEN
    EXECUTE 'INSERT INTO deadline_queue (host_id) SELECT DISTINCT n.host_id FROM new_rows n WHERE n.bucket = 1';
  ELSE
    EXECUTE $q$
      INSERT INTO deadline_queue (host_id)
      SELECT DISTINCT n.host_id
        FROM old_rows o JOIN new_rows n ON n.id = o.id
       WHERE (o.bucket = 1 OR n.bucket = 1) AND (o.bucket, o.kev, o.fix_since) IS DISTINCT FROM (n.bucket, n.kev, n.fix_since)
    $q$;
  END IF;
  RETURN NULL;
END;
$$;
