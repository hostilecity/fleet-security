require "rails_helper"
require Rails.root.join("db/migrate/20261229005582_add_context_to_hosts")
require Rails.root.join("db/migrate/20261229005584_index_summaries_by_context")

# The migrations of ASSET-CONTEXT (#558). CREATE INDEX CONCURRENTLY cannot run in the test's transaction, so execute is
# recorded for the indexes; db/schema.rb holds the result.
RSpec.describe "The migrations for a host's context" do
  let(:connection) { ActiveRecord::Base.connection }

  def run(migration, direction) = ActiveRecord::Migration.suppress_messages { migration.public_send(direction) }

  it "drops an index a stopped build left INVALID and builds it again" do
    sent = []
    migration = IndexSummariesByContext.new
    allow(migration).to receive(:execute) { |sql| sent << sql }
    builds = IndexSummariesByContext::INDEXES.map { |name, definition| "CREATE INDEX CONCURRENTLY IF NOT EXISTS #{name} ON #{definition}" }
    run(migration, :up)
    expect(sent).to eq(builds)
    sent.clear
    connection.execute("UPDATE pg_index SET indisvalid = false WHERE indexrelid = 'host_compliance_summaries_criticality'::regclass")
    run(migration, :up)
    expect(sent).to eq(builds.dup.insert(2, "DROP INDEX CONCURRENTLY IF EXISTS host_compliance_summaries_criticality"))
  end

  it "adds the hosts' checks without reading a row, and a host saved before has nothing set" do
    host = create(:host, tags: %w[web])
    migration = AddContextToHosts.new
    run(migration, :down)
    Host.reset_column_information
    Host.where(id: host.id).update_all(name: "Renamed") # the older functions work without the columns
    expect(HostComplianceSummary.where(host_id: host.id).pick(:name_key)).to eq("renamed")
    run(migration, :up)
    checks = connection.select_rows("SELECT conname, convalidated FROM pg_constraint WHERE conname IN ('hosts_owner_valid', 'hosts_environment_valid', 'hosts_criticality_valid')").to_h
    expect(checks.keys).to match_array(AddContextToHosts::CHECKS.keys)
    expect(checks.values).to all(be(false)) # NOT VALID, for the next migration to validate
    expect(connection.select_rows("SELECT owner, environment, criticality, internet_exposed FROM hosts WHERE id = #{host.id}")).to eq([ [ nil ] * 4 ])
  ensure
    Host.reset_column_information
  end
end
