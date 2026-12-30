CREATE TRIGGER finding_deadlines_advisories_update
  AFTER UPDATE ON advisories
  REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
  FOR EACH STATEMENT
  EXECUTE FUNCTION finding_deadlines_queue();
