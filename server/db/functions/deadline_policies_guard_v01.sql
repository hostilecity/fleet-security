CREATE OR REPLACE FUNCTION deadline_policies_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  -- A policy is never edited or deleted (SLA-POLICY #551, ADR 0051): a change is a new row, so a deadline that ended keeps
  -- the policy it was judged by.
  RAISE EXCEPTION 'deadline policies are append-only: record a new one';
END;
$$;
