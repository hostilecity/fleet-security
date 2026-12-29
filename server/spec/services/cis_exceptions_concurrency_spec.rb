require "rails_helper"

# Exceptions made while hosts, rules and other exceptions change (CIS-EXCEPTIONS #550, ADR 0044). Outside the test transaction,
# so each thread commits on its own connection and the summaries are flushed at commit, as in production.
RSpec.describe CisExceptions do
  self.use_transactional_tests = false

  before do
    allow(CisEvaluationJob).to receive(:perform_later)
    @operator = create(:operator)
    @rule = define_cis_rules(cis_rule_hash(key: "exception-race", severity: "low")).first
    @host = enrolled_host(hostname: "exception-race.example.lan").first
    cis_results!(@host, @rule => "fail")
  end

  after do
    ActiveRecord::Base.connection.execute("SET session_replication_role = replica") # exceptions, hosts and audit are protected
    rule_ids = [ @rule, @other_rule ].compact.map(&:id)
    [ CisException, CisExceptionHost, CisResult ].each { |model| model.where(cis_rule_id: rule_ids).delete_all }
    ActiveRecord::Base.connection.execute("DELETE FROM cis_exception_recounts")
    [ AlertEvent, AlertRule, AlertDestination ].each(&:delete_all)
    CisRule.where(id: rule_ids).update_all(current_version_id: nil)
    CisRuleVersion.where(cis_rule_id: rule_ids).delete_all
    CisRule.where(id: rule_ids).delete_all
    AuditEntry.where(target_type: "Host", target_id: @host.id).or(AuditEntry.where(target_type: "CisRule", target_id: rule_ids)).delete_all
    [ AgentCredential, EnrollmentToken, HostComplianceSummary ].each { |model| model.where(host_id: @host.id).delete_all }
    Host.where(id: @host.id).delete_all
    Operator.where(id: @operator.id).delete_all
  ensure
    ActiveRecord::Base.connection.execute("SET session_replication_role = DEFAULT")
  end

  def params(**target) = { **target, reason: "This is what the host is for.", expires_on: (Date.current + 30).iso8601 }

  def elsewhere(&block)
    Thread.new do
      ActiveRecord::Base.connection_pool.with_connection(&block)
    rescue StandardError => e
      e
    end
  end

  # A host whose commit had already counted its exceptions, before this one could be seen, and has not finished: the
  # recount must wait for it, or the host would be in neither count.
  it "does not miss a host that gets the tag in a commit that overlaps the exception's" do
    counted, go_on = Array.new(2) { Concurrent::CountDownLatch.new(1) }
    tagging = elsewhere do |connection|
      Host.transaction do
        Host.find(@host.id).edit!({ tags: %w[web] }, actor: Audit::SYSTEM)
        connection.execute("SET CONSTRAINTS host_compliance_summaries_flush IMMEDIATE") # the flush, as at commit
        counted.count_down
        go_on.wait(10)
      end
    end
    counted.wait(10)
    expect(described_class.record!(rule: @rule, actor: @operator, params: params(tag: "web"))).to be_saved
    recount = elsewhere { CisExceptions::Recount.drain! }
    expect(recount.join(0.5)).to be_nil # waits for that commit
    go_on.count_down
    expect(tagging.value).not_to be_a(Exception)
    expect(recount.value).to eq(1)
    expect(HostComplianceSummary.find(@host.id).cis_excepted_low).to eq(1)
  end

  # The evaluation still saw the exception in force, so it told nothing; the exception's end must tell it, not miss it.
  it "tells a failure whose evaluation overlaps the end of its exception" do
    CisResult.where(cis_rule_id: @rule.id).update_all(result: "pass")
    alert_rule
    exception = described_class.record!(rule: @rule, actor: @operator, params: params(host_id: @host.id)).exception
    CisExceptions::Recount.drain!
    asked, go_on = Array.new(2) { Concurrent::CountDownLatch.new(1) }
    evaluation = elsewhere do
      Host.transaction do
        Host.lock.find(@host.id)
        CisResult.where(cis_rule_id: @rule.id).update_all(result: "fail")
        left = Alerts::CisFailures.not_excepted([ { host_id: @host.id, subject: @rule.id, severity: "low" } ])
        asked.count_down
        go_on.wait(10)
        left
      end
    end
    asked.wait(10)
    described_class.end!(exception, actor: @operator)
    recount = elsewhere { CisExceptions::Recount.drain! }
    expect(recount.join(0.5)).to be_nil # waits for that commit
    go_on.count_down
    expect(evaluation.value).to eq([])
    expect(recount.value).not_to be_a(Exception)
    expect(alert_events(Alerts::CIS_FAILED)).to eq([ [ @host.id, @rule.id.to_s ] ])
  end

  it "never leaves an exception in force on a severity raised while it was made" do
    edited, go_on = Array.new(2) { Concurrent::CountDownLatch.new(1) }
    edit = elsewhere do
      CisRule.with_write_lock do
        CisRule.define!(CisRules::Definition.from_h(cis_rule_hash(key: @rule.key, severity: "critical")), actor: @operator)
        edited.count_down
        go_on.wait(10)
      end
    end
    edited.wait(10)
    making = elsewhere { described_class.record!(rule: @rule, actor: @operator, params: params(host_id: @host.id)) }
    expect(making.join(0.5)).to be_nil # waits for the edit
    go_on.count_down
    expect(edit.value).not_to be_a(Exception)
    expect(making.value.exception).to have_attributes(severity: "critical", in_force?: true)
  end

  it "counts two requests of one operator one after the other for the second factor" do
    9.times { |i| described_class.record!(rule: @rule, actor: @operator, params: params(tag: "t#{i}")) }
    allow(described_class).to receive(:recent_count).and_wrap_original { |original, *args, **kw| original.call(*args, **kw).tap { sleep 0.2 } }
    outcomes = %w[a b].map { |tag| elsewhere { described_class.record!(rule: @rule, actor: @operator, params: params(tag:)) } }.map(&:value)
    expect(outcomes.map(&:saved?)).to contain_exactly(true, false)
    expect(outcomes.reject(&:saved?).sole.errors.keys).to eq([ :second_factor_code ])
  end

  # Review of #601: each has written the operator's id on the one it ends, which locks that row for the foreign key, before it
  # asks for the row to count the operator's exceptions.
  it "replaces two exceptions of one operator at once without a deadlock" do
    old = %w[a b].map { |tag| described_class.record!(rule: @rule, actor: Audit::SYSTEM, params: params(tag:)).exception }
    @other_rule = define_cis_rules(cis_rule_hash(key: "exception-race-2", severity: "low")).first
    old[1] = described_class.record!(rule: @other_rule, actor: Audit::SYSTEM, params: params(tag: "b")).exception
    both_ended = Concurrent::CyclicBarrier.new(2)
    allow(described_class).to receive(:finish_by!).and_wrap_original { |original, *args, **kw| original.call(*args, **kw).tap { both_ended.wait(5) } }
    outcomes = old.map { |exception| elsewhere { described_class.replace!(exception, actor: @operator, params: params) } }.map(&:value)
    expect(outcomes.grep(Exception)).to eq([])
    expect(outcomes).to all(be_saved)
  end

  it "keeps one exception when two are made at once for the same place" do
    outcomes = Array.new(2) { elsewhere { described_class.record!(rule: @rule, actor: @operator, params: params(host_id: @host.id)) } }.map(&:value)
    expect(outcomes.map(&:saved?)).to contain_exactly(true, false)
    expect(CisException.current.where(host_id: @host.id).count).to eq(1)
  end
end
