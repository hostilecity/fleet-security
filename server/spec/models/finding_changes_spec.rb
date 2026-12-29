require "rails_helper"
require "rake"

# The place in the order in which findings change (API-FINDINGS #553, ADR 0041). What a reader sees with it:
# spec/requests/api/operator/finding_changes_spec.rb. CREATE INDEX CONCURRENTLY cannot run in the test's transaction, so its
# statements are caught here; db/schema.rb holds the index.
RSpec.describe FindingChanges do
  let(:connection) { ActiveRecord::Base.connection }

  it "names the database's history without telling anything about the server" do
    epoch = connection.select_value("SELECT #{described_class::EPOCH_SQL}")
    expect(epoch).to match(/\A\d+\.\d+\.\d+\z/)
    expect(described_class.epoch_digest(epoch)).to match(/\A\h{12}\z/)
    expect(described_class.epoch_digest(epoch)).not_to eq(described_class.epoch_digest("#{epoch}1"))
  end

  it "builds the index unless it is there, and at container start only on a findings heap within the limit" do
    expect(described_class.build_index!).to eq("#{described_class::INDEX}: already built")
    connection.execute("DROP INDEX #{described_class::INDEX}")
    ran = []
    allow(connection).to receive(:execute).and_wrap_original { |original, sql, *rest| sql.include?("CONCURRENTLY") ? ran << sql : original.call(sql, *rest) }
    stub_const("VulnerabilityTriage::Checks::INLINE_BYTES", -1)
    expect(described_class.build_index!(inline: true)).to match(/not built \(\d+ MB of findings\): run bin\/rails vulnerabilities:index_changes/)
    expect(ran).to eq([])
    expect(described_class.build_index!).to eq("#{described_class::INDEX}: built")
    expect(ran).to eq([ "DROP INDEX CONCURRENTLY IF EXISTS #{described_class::INDEX}", "CREATE INDEX CONCURRENTLY #{described_class::INDEX} ON #{described_class::INDEX_ON}" ])
  end

  it "builds it from bin/rails vulnerabilities:index_changes" do
    Rails.application.load_tasks if Rake::Task.tasks.none? { |task| task.name == "vulnerabilities:index_changes" }
    Rake::Task["vulnerabilities:index_changes"].reenable
    expect { Rake::Task["vulnerabilities:index_changes"].invoke }.to output("#{described_class::INDEX}: already built\n").to_stdout
  end
end
