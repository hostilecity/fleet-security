CREATE TRIGGER deadline_policies_no_truncate
  BEFORE TRUNCATE ON deadline_policies
  FOR EACH STATEMENT
  EXECUTE FUNCTION deadline_policies_guard();
