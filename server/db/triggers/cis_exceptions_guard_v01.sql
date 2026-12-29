CREATE TRIGGER cis_exceptions_guard
  BEFORE INSERT OR UPDATE OR DELETE ON cis_exceptions
  FOR EACH ROW
  EXECUTE FUNCTION cis_exceptions_guard();
