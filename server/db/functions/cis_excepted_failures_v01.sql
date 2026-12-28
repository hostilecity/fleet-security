CREATE OR REPLACE FUNCTION cis_excepted_failures(host_ids bigint[])
RETURNS TABLE (host_id bigint, cis_rule_id bigint, cis_exception_id bigint, severity text)
LANGUAGE sql
STABLE
AS $$
  -- The failed CIS results that an exception covers now (CIS-EXCEPTIONS #550, ADR 0044): the one place that says what an
  -- exception applies to. The summaries, cis_exception_hosts and the operator API all read it. A failure covered by two
  -- exceptions has two rows, so count rules, not rows.
  --
  -- Only a stored failure is covered: a result that could not be read or was not evaluated is not known, and is never
  -- excepted. An exception covers it while it has not ended, is not suspended, and has not passed its last day (UTC); its
  -- host is the exception's, or has its tag now; and the severity the failure is counted under is not above the one the
  -- exception was made for. That last test holds even before the suspension is written. A retired host has none.
  SELECT r.host_id, r.cis_rule_id, e.id, s.severity
    FROM (
      SELECT x.id, x.cis_rule_id, x.severity, h.id AS host_id
        FROM hosts h
        JOIN cis_exceptions x ON x.host_id = h.id
       WHERE h.id = ANY (host_ids) AND h.enrollment_state <> 'retired'
         AND x.ended_at IS NULL AND x.suspended_at IS NULL AND x.expires_on >= (now() AT TIME ZONE 'UTC')::date
      UNION ALL
      SELECT x.id, x.cis_rule_id, x.severity, h.id
        FROM hosts h
        CROSS JOIN LATERAL (SELECT DISTINCT unnest(h.tags) AS tag) t
        JOIN cis_exceptions x ON x.tag = t.tag
       WHERE h.id = ANY (host_ids) AND h.enrollment_state <> 'retired'
         AND x.ended_at IS NULL AND x.suspended_at IS NULL AND x.expires_on >= (now() AT TIME ZONE 'UTC')::date
    ) e
    JOIN cis_results r ON r.host_id = e.host_id AND r.cis_rule_id = e.cis_rule_id AND r.result = 'fail'
    JOIN cis_rules ru ON ru.id = r.cis_rule_id
    LEFT JOIN cis_rule_versions rv ON rv.id = r.cis_rule_version_id
    LEFT JOIN cis_rule_versions cv ON cv.id = ru.current_version_id
    CROSS JOIN LATERAL (SELECT COALESCE(rv.severity, cv.severity)::text AS severity) s
   WHERE array_position(ARRAY['low', 'medium', 'high', 'critical'], s.severity)
         <= array_position(ARRAY['low', 'medium', 'high', 'critical'], e.severity::text);
$$;
