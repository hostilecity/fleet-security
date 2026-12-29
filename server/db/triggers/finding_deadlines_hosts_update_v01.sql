CREATE TRIGGER finding_deadlines_hosts_update
  AFTER UPDATE OF tags, enrollment_state ON hosts
  FOR EACH ROW
  WHEN (OLD.tags IS DISTINCT FROM NEW.tags
        OR (OLD.enrollment_state = 'retired') IS DISTINCT FROM (NEW.enrollment_state = 'retired'))
  EXECUTE FUNCTION finding_deadlines_queue();
