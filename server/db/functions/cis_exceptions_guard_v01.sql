CREATE OR REPLACE FUNCTION cis_exceptions_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  -- Exceptions are kept as the record of what was decided (CIS-EXCEPTIONS #550), as finding decisions are: never deleted.
  IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
    RAISE EXCEPTION 'CIS exceptions are never deleted: % is not allowed', TG_OP
      USING ERRCODE = 'insufficient_privilege';
  END IF;

  IF TG_OP = 'INSERT' THEN
    IF NEW.ended_at IS NOT NULL OR NEW.suspended_at IS NOT NULL THEN
      RAISE EXCEPTION 'new CIS exceptions start in force'
        USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
  END IF;

  -- Ended is final, and a suspended one never comes back: the operator replaces it.
  IF OLD.ended_at IS NOT NULL THEN
    RAISE EXCEPTION 'CIS exception % ended (%); it cannot change', OLD.id, OLD.ended_why
      USING ERRCODE = 'check_violation';
  END IF;
  IF OLD.suspended_at IS NOT NULL AND (NEW.suspended_at, NEW.suspended_severity) IS DISTINCT FROM (OLD.suspended_at, OLD.suspended_severity) THEN
    RAISE EXCEPTION 'CIS exception % is suspended; it can only end', OLD.id
      USING ERRCODE = 'check_violation';
  END IF;

  -- What is excepted, where, by whom and at which severity never change. Only the reason, the last day, the suspension
  -- and the end may.
  IF (NEW.id, NEW.cis_rule_id, NEW.host_id, NEW.tag, NEW.severity, NEW.created_by_id, NEW.created_at, NEW.request_id)
     IS DISTINCT FROM (OLD.id, OLD.cis_rule_id, OLD.host_id, OLD.tag, OLD.severity, OLD.created_by_id, OLD.created_at, OLD.request_id) THEN
    RAISE EXCEPTION 'a CIS exception''s rule, host, tag, severity and author never change'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END;
$$;
