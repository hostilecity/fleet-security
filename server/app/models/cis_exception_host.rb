# One host on which an exception covers a failure now (CIS-EXCEPTIONS #550, ADR 0044). Derived: only the database function
# host_compliance_summaries_exceptions writes it, with the summary's excepted counts. For the number of hosts of an exception
# or a rule, without reading the fleet's results. Hosts in the fleet, whatever their enrollment state.
class CisExceptionHost < ApplicationRecord
  self.primary_key = %i[host_id cis_exception_id]

  def readonly? = true

  # { exception id => hosts }, nil for one whose hosts are still being recounted (CisExceptions::Recount). One statement, so
  # a recount that ends meanwhile never leaves an old number that reads as final.
  def self.counts_by_exception(ids)
    return {} if ids.empty?

    sql = <<~SQL.squish
      SELECT e.id, CASE WHEN q.cis_exception_id IS NULL THEN (SELECT count(*) FROM cis_exception_hosts x WHERE x.cis_exception_id = e.id) END
        FROM cis_exceptions e LEFT JOIN cis_exception_recounts q ON q.cis_exception_id = e.id WHERE e.id IN (?)
    SQL
    connection.select_rows(sanitize_sql_array([ sql, ids ])).to_h { |id, hosts| [ id.to_i, hosts&.to_i ] }
  end

  # Hosts whose failure of the rule is excepted, each once however many exceptions cover it.
  def self.count_for_rule(rule_id) = where(cis_rule_id: rule_id).distinct.count(:host_id)

  # { rule id => the same } for every rule. It groups every row, so one rule's page uses count_for_rule.
  def self.counts_by_rule = group(:cis_rule_id).distinct.count(:host_id)
end
