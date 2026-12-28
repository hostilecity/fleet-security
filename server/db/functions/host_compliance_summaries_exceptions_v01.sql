CREATE OR REPLACE FUNCTION host_compliance_summaries_exceptions(host_ids bigint[])
RETURNS void
LANGUAGE plpgsql
SET jit = off -- planned at each call, so with many exceptions compiling it would cost seconds a batch
AS $$
BEGIN
  -- Counts the hosts' excepted failures again (CIS-EXCEPTIONS #550, ADR 0044): cis_exception_hosts, one row per host and
  -- exception that covers a failure on it, and the summaries' cis_excepted_* columns. Called at commit by
  -- host_compliance_summaries_flush for the hosts whose results, tags or state changed, by CisExceptionRecountJob for
  -- those an exception covers or covered, and by the rebuild. Rows already right are not written.
  IF host_ids IS NULL OR cardinality(host_ids) = 0 THEN
    RETURN;
  END IF;

  -- The summary rows first, in host order, as every flush takes them: they also keep two recounts of one host apart.
  PERFORM 1 FROM host_compliance_summaries s WHERE s.host_id = ANY (host_ids) ORDER BY s.host_id FOR UPDATE;

  -- Shared, to the end of the transaction. CisExceptionRecountJob takes it exclusively for a moment before it looks up an
  -- exception's hosts, so it sees what every recount that could not see the exception wrote. Taken after the summary
  -- rows, so nothing that holds it waits for them.
  PERFORM pg_advisory_xact_lock_shared(hashtext('cis_exceptions:recount'));

  -- Nearly every commit, where no exception is in force: two index probes.
  IF NOT EXISTS (SELECT 1 FROM cis_exceptions e WHERE e.ended_at IS NULL)
     AND NOT EXISTS (SELECT 1 FROM cis_exception_hosts x WHERE x.host_id = ANY (host_ids)) THEN
    RETURN;
  END IF;

  -- Through EXECUTE, so it is planned for this number of hosts: a kept plan would be the one for a few (#224). No join on
  -- covered either, whose size the planner cannot know: a nested loop over it took 7 s for 1,000 hosts, where this takes
  -- under 0.1 s.
  EXECUTE $q$
    WITH covered AS MATERIALIZED (
      SELECT f.host_id, f.cis_rule_id, f.cis_exception_id, f.severity FROM cis_excepted_failures($1) f
    ), gone AS (
      DELETE FROM cis_exception_hosts x
       WHERE x.host_id = ANY ($1) AND (x.host_id, x.cis_exception_id) NOT IN (SELECT c.host_id, c.cis_exception_id FROM covered c)
    ), added AS (
      INSERT INTO cis_exception_hosts (host_id, cis_exception_id, cis_rule_id)
      SELECT c.host_id, c.cis_exception_id, c.cis_rule_id FROM covered c
      ON CONFLICT DO NOTHING
    )
    UPDATE host_compliance_summaries s
       SET cis_excepted_critical = n.critical, cis_excepted_high = n.high, cis_excepted_medium = n.medium, cis_excepted_low = n.low
      FROM (
        SELECT a.host_id,
               count(DISTINCT a.cis_rule_id) FILTER (WHERE a.severity = 'critical')::integer AS critical,
               count(DISTINCT a.cis_rule_id) FILTER (WHERE a.severity = 'high')::integer AS high,
               count(DISTINCT a.cis_rule_id) FILTER (WHERE a.severity = 'medium')::integer AS medium,
               count(DISTINCT a.cis_rule_id) FILTER (WHERE a.severity = 'low')::integer AS low
          FROM (SELECT c.host_id, c.cis_rule_id, c.severity FROM covered c
                UNION ALL
                SELECT unnest($1), NULL, NULL) a -- every host, so one with nothing covered goes back to 0
         GROUP BY a.host_id
      ) n
     WHERE s.host_id = n.host_id
       AND (s.cis_excepted_critical, s.cis_excepted_high, s.cis_excepted_medium, s.cis_excepted_low)
           IS DISTINCT FROM (n.critical, n.high, n.medium, n.low)
  $q$ USING host_ids;
END;
$$;
