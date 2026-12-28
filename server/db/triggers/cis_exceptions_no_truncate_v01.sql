CREATE TRIGGER cis_exceptions_no_truncate
  BEFORE TRUNCATE ON cis_exceptions
  FOR EACH STATEMENT
  EXECUTE FUNCTION cis_exceptions_guard();
