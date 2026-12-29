CREATE TRIGGER finding_deadlines_findings_insert
  AFTER INSERT ON vulnerability_findings
  REFERENCING NEW TABLE AS new_rows
  FOR EACH STATEMENT
  EXECUTE FUNCTION finding_deadlines_queue();
