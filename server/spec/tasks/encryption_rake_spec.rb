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
    with_another_key { expect(run(new_key: "ask")).to include("lost with the key: the second factor of 2 operators. Will be removed", "Secrets it reads: 0, secrets it cannot read: 2") }
    expect([ SecondFactor.count, stored ]).to eq([ 2, before ])
  end

  it "takes neither of two keys when each reads only some of the secrets, the oldest or not, and gives both numbers" do
    enrol_second_factor(create(:operator))
    with_another_key do
      2.times { enrol_second_factor(create(:operator)) }
      connection.execute("DELETE FROM ar_internal_metadata WHERE key = 'fleet_encryption_key_check'")
      expect(run).to start_with("exit 1: encryption key: it reads 2 of the stored secrets and cannot read 1")
      expect(stored).to be_nil
      EncryptionKeyCheck.send(:record!) # as if this key's value had been stored
      expect(run).to start_with("exit 1: encryption key: it reads 2")
    end
    before = stored
    expect(before).to be_present
    allow(Rails.configuration.active_record.encryption).to receive(:primary_key).and_call_original
    expect(run).to start_with("exit 1: encryption key: it reads 1 of the stored secrets and cannot read 2")
    expect(run(new_key: "ask")).to include("the second factor of 3 operators. Will be removed", "Secrets it reads: 1, secrets it cannot read: 2")
    expect(stored).to eq(before)
    expect(run(new_key: "1")).to include("Second factors removed: 3")
    expect(run).to include("it belongs to this database")
  end

  it "counts a set-up that is half done among the secrets" do
    run
    SecondFactors.begin_enrolment!(OperatorSession.start!(create(:operator)).first)
    with_another_key { enrol_second_factor(create(:operator)) }
    expect(run).to start_with("exit 1: encryption key: it reads 1 of the stored secrets and cannot read 1")
  end

  # Review of #643, fourth pass: it has no use any more, and the way out would cost every second factor.
  it "leaves out a set-up of a session that has ended, signed out, idle or too old" do
    ended = { revoked_at: Time.current }, { last_seen_at: (OperatorSession.idle_timeout + 1.minute).ago }, { created_at: (OperatorSession.absolute_timeout + 1.minute).ago }
    sessions = ended.map { |state| OperatorSession.start!(create(:operator)).first.tap { |session| SecondFactors.begin_enrolment!(session) && session.update!(state) } }
    with_another_key do
      enrol_second_factor(create(:operator))
      expect(run).to include("it belongs to this database")
      expect(run(new_key: "ask")).to include("it belongs to this database")
      expect(sessions.map(&:live?)).to eq([ false ] * 3)
      expect(OperatorSession.live.count).to eq(0)
    end
    expect(run).to start_with("exit 1:") # the key of the ended ones alone is no proof of it
  end

  describe "with alert destinations" do
    before { resolve_alert_hosts_to("10.0.0.5") }

    def destination(name) = Alerts::Setup.create_destination!(name:, url: "https://hooks.example.com/#{name}", actor: Audit::SYSTEM).record

    it "refuses another key when they are all there is, without a check value too" do
      destination("chat")
      with_another_key { expect(run).to start_with("exit 1: encryption key: it is not the one that this database's encrypted values") }
      expect(stored).to be_nil
      expect(run).to include("it belongs to this database")
    end

    it "names them before the key is given up, keeps them, and says until they are made again that it cannot read them" do
      run
      enrol_second_factor(create(:operator))
      SecondFactors.begin_enrolment!(OperatorSession.start!(create(:operator)).first)
      lost = [ destination("chat"), destination("pager") ]
      Alerts::Setup.create_rule!(name: "All", destination: lost.first, kinds: %w[all], actor: Audit::SYSTEM)
      with_another_key do
        expect(run(new_key: "ask").lines.map(&:chomp)).to match([
          start_with("lost with the key: the second factor of 1 operator. Will be removed."), "lost with the key: 1 set-up of a second factor, half done. Will be removed",
          start_with("lost with the key: the address, and a webhook's signing secret, of 2 alert destinations. No alert reaches them until"), "encryption key: not the right one. Secrets it reads: 0, secrets it cannot read: 6"
        ])
        expect(run(new_key: "1")).to include("Second factors removed: 1. Alert destinations it cannot read: 2.")
        expect(second_factor_audits.last.changeset).to include("second_factors_removed" => 1, "alert_destinations_unreadable" => 2)
        2.times { expect(run).to include("it belongs to this database. Alert destinations it cannot read: 2.") }
        expect(run(new_key: "1")).to include("it belongs to this database") # not lost again
        expect(AlertRule.sole.alert_destination).to eq(lost.first)

        again = destination("new") # as the guide says: made again, the rules moved there, and the old ones deleted
        expect(Alerts::Setup.update_rule!(AlertRule.sole, name: "All", destination: again, kinds: %w[all], actor: Audit::SYSTEM)).to be_present
        expect(AlertRule.sole.alert_destination).to eq(again)
        lost.each { |old| Alerts::Setup.delete_destination!(AlertDestination.find(old.id), actor: Audit::SYSTEM) }
        expect(run).to end_with("it belongs to this database\n")

        enrol_second_factor(create(:operator))
      end
      allow(Rails.configuration.active_record.encryption).to receive(:primary_key).and_call_original
      expect(run).to start_with("exit 1:") # the key given up is not taken back
    end

    it "judges a database from before alerts by what it has" do
      run
      allow(AlertDestination).to receive(:table_exists?).and_return(false)
      with_another_key { expect(run).to start_with("exit 1: encryption key: it is not the one") }
    end
  end

  # A new encrypted column belongs in EncryptionKeyCheck::ENCRYPTED: else a lost key is taken as right, or given up without a word about it.
  it "knows every encrypted column there is" do
    Rails.application.eager_load!
    encrypted = ActiveRecord::Base.descendants.reject(&:abstract_class?).to_h { |model| [ model.name, model.encrypted_attributes.to_a.sort ] }.reject { |_, columns| columns.empty? }
    expect(EncryptionKeyCheck::ENCRYPTED.to_h { |kind| [ kind.model, kind.columns.sort ] }).to eq(encrypted)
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
