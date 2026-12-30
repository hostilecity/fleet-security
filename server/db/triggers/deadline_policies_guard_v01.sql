CREATE TRIGGER deadline_policies_guard
  BEFORE UPDATE OR DELETE ON deadline_policies
  FOR EACH ROW
  EXECUTE FUNCTION deadline_policies_guard();
