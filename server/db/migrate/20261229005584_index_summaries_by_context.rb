# After 20261229005581 (ASSET-CONTEXT #558), outside a transaction (CREATE INDEX CONCURRENTLY needs it): the indexes the
# lists' filters by owner, environment, criticality and internet exposure read, with the name tie-break (ADR 0026). They
# hold the hosts with none set too, since "not set" is a filter as well: what is left to fill in. An index a stopped build
# left INVALID is dropped and built again.
class IndexSummariesByContext < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  INDEXES = { "owner" => "owner_key", "environment" => "environment", "criticality" => "criticality", "internet_exposed" => "internet_exposed" }.to_h do |name, column|
    [ "host_compliance_summaries_#{name}", "host_compliance_summaries (#{column}, name_key, host_id) WHERE enrollment_state::text <> 'retired'::text" ]
  end.freeze

  def up
    INDEXES.each do |name, definition|
      invalid = select_value("SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = #{quote(name)} AND NOT i.indisvalid")
      execute "DROP INDEX CONCURRENTLY IF EXISTS #{name}" if invalid
      execute "CREATE INDEX CONCURRENTLY IF NOT EXISTS #{name} ON #{definition}"
    end
  end

  def down
    INDEXES.each_key { |name| execute "DROP INDEX CONCURRENTLY IF EXISTS #{name}" }
  end
end
