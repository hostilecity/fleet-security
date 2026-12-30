CREATE TRIGGER finding_fix_since_update
  BEFORE UPDATE ON vulnerability_findings
  FOR EACH ROW
  WHEN ((OLD.bucket = 1) IS DISTINCT FROM (NEW.bucket = 1))
  EXECUTE FUNCTION finding_fix_since();
