CREATE TRIGGER cis_exceptions_changed
  AFTER INSERT OR UPDATE OF suspended_at, ended_at ON cis_exceptions
  FOR EACH ROW
  EXECUTE FUNCTION cis_exceptions_changed();
