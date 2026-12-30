CREATE TRIGGER finding_fix_since_insert
  BEFORE INSERT ON vulnerability_findings
  FOR EACH ROW
  WHEN (NEW.bucket = 1 AND NEW.fix_since IS NULL)
  EXECUTE FUNCTION finding_fix_since();
