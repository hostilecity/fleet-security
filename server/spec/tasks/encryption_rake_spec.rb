require "rails_helper"
require "rake"

# FR-6.15, ADR 0049: another encryption key over existing data is found before the server starts.
RSpec.describe "encryption:check" do
  before(:all) { Rails.application.load_tasks if Rake::Task.tasks.none? { |task| task.name == "encryption:check" } }

  let(:connection) { ApplicationRecord.connection }

  def run(new_key: nil)
    Rake::Task["encryption:check"].reenable
    stub_const("ENV", ENV.to_h.merge("NEW_KEY" => new_key))
    output = StringIO.new
    $stdout = $stderr = output
    Rake::Task["encryption:check"].invoke
    output.string
  rescue SystemExit => e
    "exit #{e.status}: #{output.string}"
  ensure
    $stdout = STDOUT
    $stderr = STDERR
  end

  def stored = connection.select_value("SELECT value FROM ar_internal_metadata WHERE key = 'fleet_encryption_key_check'")

  # As a server started with another FLEET_ENCRYPTION_KEY.
  def with_another_key
    allow(Rails.configuration.active_record.encryption).to receive(:primary_key).and_return("b" * 64)
    other = ActiveRecord::Encryption::DerivedSecretKeyProvider.new("b" * 64)
    ActiveRecord::Encryption.with_encryption_context(key_provider: other) { yield }
  end

  it "records a check value that is not the key, and accepts the same key again" do
    expect(run).to include("it belongs to this database")
    expect(stored).to match(/\A\h{64}\z/)
    expect(stored).not_to include(Rails.configuration.active_record.encryption.primary_key)
    expect { run }.not_to change { stored }
  end

  it "refuses another key, also when nobody has a second factor yet, and changes nothing" do
    run
    before = stored
    with_another_key { expect(run).to start_with("exit 1: encryption key: it is not the one") }
    expect(stored).to eq(before)
  end

  it "judges a database without a check value by its second factors" do
    enrol_second_factor(create(:operator))
    ActiveRecord::Base.connection.execute("UPDATE second_factors SET secret = #{connection.quote({ p: 'AAAA', h: { iv: 'AAAAAAAAAAAAAAAA', at: 'AAAAAAAAAAAAAAAAAAAAAA==' } }.to_json)}")
    expect(run).to start_with("exit 1:")
    expect(stored).to be_nil
  end

  it "says so when the database is not set up yet" do
    allow(ApplicationRecord.connection).to receive(:table_exists?).and_return(false)
    expect(run).to include("the database is new")
  end

  it "takes a new key when asked, removing the second factors that nothing can read, with an audit entry each" do
    run
    operator = create(:operator)
    enrol_second_factor(operator)
    with_another_key do
      expect(run(new_key: "1")).to include("Second factors removed: 1")
      expect(run).to include("it belongs to this database")
    end
    expect(operator.reload.second_factor).to be_nil
    expect(second_factor_audits.pluck(:action)).to eq([ Audit::Actions::SECOND_FACTOR_RESET ])
  end
end
