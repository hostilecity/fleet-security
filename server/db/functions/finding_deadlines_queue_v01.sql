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
  --
  -- kind: 2 when the change can move the day of a deadline that goes on (severity, known exploited, tags), so one that ends
  -- before the host is worked out is not judged by the old day; 1 when findings only entered or left Fix available.
  -- queued_at: when the change was made, by the clock that wrote it (updated_at), since it is compared with when a finding resolved.
  IF NOT COALESCE((SELECT p.active FROM deadline_policies p ORDER BY p.id DESC LIMIT 1), false) THEN
    RETURN NULL;
  END IF;

  -- hosts (row; the WHEN clause: its tags changed, or it was retired).
  IF TG_TABLE_NAME = 'hosts' THEN
    INSERT INTO deadline_queue (host_id, kind, queued_at) VALUES (NEW.id, 2, NEW.updated_at);

  -- advisories (statement): a new severity moves the deadline of every finding with a fix for it.
  ELSIF TG_TABLE_NAME = 'advisories' THEN
    EXECUTE $q$
      INSERT INTO deadline_queue (host_id, kind, queued_at)
      SELECT f.host_id, 2, min(n.updated_at)
        FROM old_rows o JOIN new_rows n ON n.id = o.id JOIN vulnerability_findings f ON f.advisory_id = n.id
       WHERE o.severity <> n.severity AND f.bucket = 1
       GROUP BY f.host_id
    $q$;

  -- vulnerability_findings (statement): one entered or left Fix available, or its known exploited flag changed in it.
  ELSIF TG_OP = 'INSERT' THEN
    EXECUTE 'INSERT INTO deadline_queue (host_id, kind, queued_at) SELECT n.host_id, 1, min(n.updated_at) FROM new_rows n WHERE n.bucket = 1 GROUP BY n.host_id';
  ELSE
    EXECUTE $q$
      INSERT INTO deadline_queue (host_id, kind, queued_at)
      SELECT n.host_id, max(CASE WHEN o.bucket = 1 AND n.bucket = 1 AND o.kev IS DISTINCT FROM n.kev THEN 2 ELSE 1 END), min(n.updated_at)
        FROM old_rows o JOIN new_rows n ON n.id = o.id
       WHERE (o.bucket = 1 OR n.bucket = 1) AND (o.bucket, o.kev, o.fix_since) IS DISTINCT FROM (n.bucket, n.kev, n.fix_since)
       GROUP BY n.host_id
    $q$;
  END IF;
  RETURN NULL;
END;
$$;
