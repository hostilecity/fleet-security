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
    source = "bin/rails encryption:check NEW_KEY=1 on the server"
    expect(second_factor_audits.pluck(:actor_type, :action, :changeset)).to eq([
      [ "system", "second_factor.reset", { "second_factor" => [ SecondFactors::METHOD, nil ], "source" => source } ],
      [ "system", "second_factor.encryption_key_replaced", { "second_factors_removed" => 1, "source" => source } ]
    ])
  end

  it "never gives up a key that is right, by the check value or by a second factor it can read" do
    run
    operator = create(:operator)
    enrol_second_factor(operator)
    expect(run(new_key: "ask")).to include("it belongs to this database")
    expect(run(new_key: "1")).to include("it belongs to this database")
    connection.execute("UPDATE ar_internal_metadata SET value = 'other' WHERE key = 'fleet_encryption_key_check'")
    expect(run(new_key: "1")).to include("it belongs to this database")
    expect(run).to include("it belongs to this database")
    expect(stored).to match(/\A\h{64}\z/)
    expect(operator.reload.second_factor).to be_present
    expect(second_factor_audits).to be_empty
  end

  it "says what a new key costs, and changes nothing by saying so" do
    run
    2.times { enrol_second_factor(create(:operator)) }
    before = stored
    with_another_key { expect(run(new_key: "ask")).to include("Second factors: 2, secrets it reads: 0, secrets it cannot read: 2") }
    expect([ SecondFactor.count, stored ]).to eq([ 2, before ])
  end

  it "takes neither of two keys when each reads only some of the secrets, the oldest or not, and gives both numbers" do
    enrol_second_factor(create(:operator))
    with_another_key do
      2.times { enrol_second_factor(create(:operator)) }
      connection.execute("DELETE FROM ar_internal_metadata WHERE key = 'fleet_encryption_key_check'")
      expect(run).to start_with("exit 1: encryption key: it reads 2 of the stored second-factor secrets and cannot read 1")
      expect(stored).to be_nil
      EncryptionKeyCheck.send(:record!) # as if this key's value had been stored
      expect(run).to start_with("exit 1: encryption key: it reads 2")
    end
    before = stored
    expect(before).to be_present
    allow(Rails.configuration.active_record.encryption).to receive(:primary_key).and_call_original
    expect(run).to start_with("exit 1: encryption key: it reads 1 of the stored second-factor secrets and cannot read 2")
    expect(run(new_key: "ask")).to include("Second factors: 3, secrets it reads: 1, secrets it cannot read: 2")
    expect(stored).to eq(before)
    expect(run(new_key: "1")).to include("Second factors removed: 3")
    expect(run).to include("it belongs to this database")
  end

  it "counts a set-up that is half done among the secrets" do
    run
    SecondFactors.begin_enrolment!(OperatorSession.start!(create(:operator)).first)
    with_another_key { enrol_second_factor(create(:operator)) }
    expect(run).to start_with("exit 1: encryption key: it reads 1 of the stored second-factor secrets and cannot read 1")
  end

  it "shows the real error when giving up a key fails half-way, and undoes it all" do
    run
    enrol_second_factor(create(:operator))
    before = stored
    allow(Audit).to receive(:record).and_call_original
    allow(Audit).to receive(:record).with(hash_including(action: "second_factor.encryption_key_replaced")).and_raise("the real error")
    with_another_key { expect { ActiveRecord::Base.transaction(requires_new: true) { EncryptionKeyCheck.accept_new_key! } }.to raise_error("the real error") }
    expect([ SecondFactor.count, SecondFactorRecoveryCode.count.positive?, stored ]).to eq([ 1, true, before ])
  end

  it "clears a set-up that was begun with the lost key, so that person can begin again" do
    run
    operator = create(:operator)
    session = OperatorSession.start!(operator).first
    expect(SecondFactors.begin_enrolment!(session)).to be_present
    with_another_key do
      expect(run(new_key: "1")).to include("Second factors removed: 0")
      expect(session.reload.pending_second_factor_secret).to be_nil
      expect(SecondFactors.begin_enrolment!(session)).to be_present
    end
    expect(second_factor_audits.pluck(:action)).to eq([ "second_factor.encryption_key_replaced" ])
  end
end
