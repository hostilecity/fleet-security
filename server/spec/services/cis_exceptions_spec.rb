require "rails_helper"

# Exceptions to CIS-aligned rules (CIS-EXCEPTIONS #550, FR-6.6, ADR 0044): what one covers, how it is made, changed and ended,
# and that the counts kept follow every change, checked against a count of the rows made again in Ruby.
RSpec.describe CisExceptions do
  before { allow(CisEvaluationJob).to receive(:perform_later) } # results are written directly

  let(:operator) { create(:operator) }
  let!(:rules) { compliance_rules(2) }
  let(:rule) { rules["medium"].first }
  let(:today) { Date.current }


  def host!(name, tags: [], **results)
    enrolled_host(name:, hostname: "#{name}.example.lan").first.tap do |host|
      host.edit!({ tags: }, actor: Audit::SYSTEM) if tags.any?
      cis_results!(host, results.transform_keys { |key| CisRule.find_by!(key: key.to_s.tr("_", "-")) }) if results.any?
    end
  end

  def record!(rule: self.rule, actor: operator, reason: "This is what the host is for.", expires_on: today + 30, stepped_up: false, now: Time.current, **target)
    CisExceptions.record!(rule:, actor:, params: { **target, reason:, expires_on: expires_on.to_s }, stepped_up:, now:)
  end

  def exception!(...) = record!(...).tap { |outcome| expect(outcome.errors).to eq({}) }.exception.tap { CisExceptions::Recount.drain! }

  # An exception as an older one would be, written past the service.
  def old_exception!(created_at:, expires_on:, rule: self.rule, **target)
    CisException.create!(cis_rule: rule, reason: "Made some time ago.", severity: rule.current_version.severity, created_by: operator, created_at:, expires_on:, **target)
                .tap { CisExceptions::Recount.drain! }
  end

  def excepted(host) = HostComplianceSummary.where(host_id: host.id).pick(*%i[cis_excepted_critical cis_excepted_high cis_excepted_medium cis_excepted_low])

  # The same, from the rows, by the rule as ADR 0044 words it. Also checks the hosts of each exception.
  def expect_counts_right
    active = CisException.all.select(&:in_force?)
    pairs = Host.in_fleet.flat_map do |host|
      CisResult.where(host:, result: "fail").includes(:cis_rule_version, cis_rule: :current_version).flat_map do |result|
        severity = (result.cis_rule_version || result.cis_rule.current_version).severity
        active.select { |e| e.cis_rule_id == result.cis_rule_id && (e.host_id == host.id || host.tags.include?(e.tag)) && CisException.rank(severity) <= CisException.rank(e.severity) }
              .map { |e| [ host.id, e.id, result.cis_rule_id, severity ] }
      end
    end
    expect(CisExceptionHost.pluck(:host_id, :cis_exception_id, :cis_rule_id)).to match_array(pairs.map { |pair| pair.first(3) })
    Host.find_each do |host|
      mine = pairs.select { |id, *| id == host.id }.uniq { |_, _, rule_id, _| rule_id }.map(&:last)
      expect(excepted(host)).to eq(%w[critical high medium low].map { |severity| mine.count(severity) }), host.name
    end
    expect(HostComplianceSummary.drift).to eq([])
  end

  describe "what an exception covers" do
    it "marks the failure of the host it names and leaves every stored result and count as it was" do
      host = host!("vm-01", medium_0: "fail", medium_1: "fail", low_0: "pass")
      other = host!("vm-02", medium_0: "fail")
      before = [ CisResult.order(:id).map(&:attributes), HostComplianceSummary.order(:host_id).pluck(:cis_passed, :cis_failed, :cis_medium, :pass_rate) ]
      exception = exception!(host_id: host.id)
      expect(excepted(host)).to eq([ 0, 0, 1, 0 ])
      expect(excepted(other)).to eq([ 0, 0, 0, 0 ])
      expect([ CisResult.order(:id).map(&:attributes), HostComplianceSummary.order(:host_id).pluck(:cis_passed, :cis_failed, :cis_medium, :pass_rate) ]).to eq(before)
      expect(CisExceptionHost.counts_by_exception([ exception.id ])).to eq(exception.id => 1)
      expect_counts_right
    end

    it "covers only failures: never one that passes, could not be read, does not apply or was not evaluated" do
      hosts = %w[fail pass not_readable not_applicable not_evaluated].to_h { |result| [ result, host!("vm-#{result.tr('_', '-')}", tags: %w[web], medium_0: result) ] }
      silent = host!("vm-silent", tags: %w[web])
      exception!(tag: "web")
      expect(hosts.transform_values { |host| excepted(host).sum }).to eq("fail" => 1, "pass" => 0, "not_readable" => 0, "not_applicable" => 0, "not_evaluated" => 0)
      expect(excepted(silent)).to eq([ 0, 0, 0, 0 ])
    end

    it "follows a tag as hosts gain and lose it, and a result as it changes, at the same commit" do
      tagged, untagged = host!("vm-01", tags: %w[web], medium_0: "fail"), host!("vm-02", medium_0: "fail")
      exception!(tag: "web")
      expect([ tagged, untagged ].map { |host| excepted(host)[2] }).to eq([ 1, 0 ])

      untagged.edit!({ tags: %w[lab web] }, actor: operator)
      tagged.edit!({ tags: [] }, actor: operator)
      expect([ tagged, untagged ].map { |host| excepted(host)[2] }).to eq([ 0, 1 ])

      CisResult.where(host: untagged).update_all(result: "pass")
      expect(excepted(untagged)[2]).to eq(0)
      CisResult.where(host: untagged).update_all(result: "fail")
      late = host!("vm-03", tags: %w[web], medium_0: "fail")
      expect([ untagged, late ].map { |host| excepted(host)[2] }).to eq([ 1, 1 ])
      expect_counts_right
    end

    it "counts a failure two exceptions cover once, and keeps it excepted until both have ended" do
      host = host!("vm-01", tags: %w[web lab], medium_0: "fail")
      web, own = exception!(tag: "web"), exception!(host_id: host.id)
      expect(excepted(host)).to eq([ 0, 0, 1, 0 ])
      expect(CisExceptionHost.counts_by_rule).to eq(rule.id => 1)
      expect([ rule.id, 0 ].map { |id| CisExceptionHost.count_for_rule(id) }).to eq([ 1, 0 ])
      expect(CisExceptionHost.counts_by_exception([ web.id, own.id ])).to eq(web.id => 1, own.id => 1)
      [ web, own ].zip([ 1, 0 ]).each do |exception, left|
        described_class.end!(exception, actor: operator)
        CisExceptions::Recount.drain!
        expect(excepted(host)[2]).to eq(left)
      end
    end

    it "covers nothing on a retired host" do
      host = host!("vm-01", tags: %w[web], medium_0: "fail")
      exception!(tag: "web")
      host.retire!(actor: operator)
      expect(excepted(host)).to eq([ 0, 0, 0, 0 ])
      expect_counts_right
    end

    it "agrees with a count of the rows over a random fleet and a random history" do
      random = Random.new(550)
      all = rules.values.flatten
      hosts = Array.new(12) { |i| host!("vm-#{i}", tags: %w[web db lab].sample(random.rand(0..3), random:)).tap { |h| cis_results!(h, all.to_h { |r| [ r, %w[fail fail pass not_readable].sample(random:) ] }) } }
      100.times do
        case random.rand(13)
        when 0..5 then record!(rule: all.sample(random:), actor: Audit::SYSTEM, **(random.rand < 0.5 ? { tag: %w[web db lab].sample(random:) } : { host_id: hosts.sample(random:).id }))
        when 6 then CisException.current.to_a.sample(random:)&.then { |e| described_class.end!(e, actor: operator) }
        when 7, 8 then hosts.sample(random:).edit!({ tags: %w[web db lab].sample(random.rand(0..3), random:) }, actor: operator)
        when 9..11 then CisResult.where(host: hosts.sample(random:), cis_rule: all.sample(random:)).update_all(result: %w[fail pass].sample(random:))
        when 12 then edit_severity(all.sample(random:).reload, %w[low medium high critical].sample(random:))
        end
      end
      CisExceptions::Recount.drain!
      expect(CisExceptionHost.count).to be > 5
      expect_counts_right
    end
  end

  def edit_severity(rule, severity)
    definition = CisRules::Definition.from_h(cis_rule_hash(key: rule.key, severity:, title: rule.current_version.title))
    CisRule.with_write_lock { CisRule.define!(definition, actor: operator) }
    rule.reload
  end

  describe "a rule whose severity rises" do
    let(:host) { host!("vm-01", tags: %w[web], medium_0: "fail") }

    it "suspends the exception in the edit itself, before the rule is evaluated again, and keeps it due" do
      exception = exception!(tag: "web")
      expect(exception).to be_in_force
      host
      edit_severity(rule, "high")
      expect(exception.reload).to have_attributes(suspended?: true, due?: true, in_force?: false, current?: true, severity: "medium", suspended_severity: "high")
      CisExceptions::Recount.drain!
      expect(excepted(host)).to eq([ 0, 0, 0, 0 ])
      entry = AuditEntry.where(action: Audit::Actions::RULE_EXCEPTION_SUSPENDED).sole
      expect(entry).to have_attributes(actor_type: "system", target_type: "CisRule", target_id: rule.id, changeset: { "exception_id" => exception.id, "tag" => "web", "severity" => %w[medium high] })
      # A later fall does not bring it back: an operator decides.
      edit_severity(rule, "low")
      CisExceptions::Recount.drain!
      expect(exception.reload).to be_suspended
      expect(excepted(host)).to eq([ 0, 0, 0, 0 ])
    end

    it "leaves it in force when the severity falls or another part of the rule changes" do
      host
      exception = exception!(tag: "web")
      edit_severity(rule, "low")
      CisRule.with_write_lock { CisRule.define!(CisRules::Definition.from_h(cis_rule_hash(key: rule.key, severity: "low", title: "Another title")), actor: operator) }
      expect(exception.reload).to be_in_force
    end

    it "never covers a failure counted at a higher severity, even when nothing suspended it" do
      host
      exception!(tag: "web")
      version = rule.versions.create!(version: 2, **rule.current_version.attributes.slice(*CisRules::DEFINITION_FIELDS), severity: "critical", content_hash: "x" * 64)
      rule.update!(current_version: version)
      CisResult.where(host:).update_all(cis_rule_version_id: version.id)
      expect(HostComplianceSummary.find(host.id)).to have_attributes(cis_critical: 1, cis_excepted_critical: 0, cis_excepted_medium: 0)
      CisExceptionExpiryJob.perform_now
      expect(CisException.sole).to have_attributes(suspended?: true, suspended_severity: "critical")
    end

    it "is accepted again only by a new exception in its place" do
      host
      old = exception!(tag: "web")
      edit_severity(rule, "high")
      expect(described_class.change!(old, actor: operator, params: { reason: "Still needed on these.", expires_on: (today + 5).iso8601 }).errors[:base]).to start_with("It is suspended")
      outcome = described_class.replace!(old, actor: operator, params: { reason: "Still needed on these.", expires_on: (today + 5).iso8601 })
      CisExceptions::Recount.drain!
      expect(outcome.exception).to have_attributes(severity: "high", tag: "web", in_force?: true)
      expect(old.reload).to have_attributes(ended_why: "replaced", ended_by: operator)
      expect(excepted(host)[2]).to eq(1) # still counted at the version that was evaluated
      expect_counts_right
    end
  end

  describe "making one" do
    let(:host) { host!("vm-01", medium_0: "fail") }

    it "audits it on the rule with who, where, why and until when" do
      exception = exception!(host_id: host.id, reason: "  Runs\u0000 the office file share.\n", expires_on: today + 365)
      expect(exception).to have_attributes(reason: "Runs the office file share.", severity: "medium", created_by: operator)
      expect(AuditEntry.order(:id).last).to have_attributes(action: "rule.exception_recorded", actor_type: "operator", actor_id: operator.id, target_type: "CisRule", target_id: rule.id,
                                                           changeset: { "exception_id" => exception.id, "host_id" => host.id, "severity" => "medium", "reason" => "Runs the office file share.", "until" => (today + 365).iso8601 })
    end

    it "refuses a missing or double target, an unknown or retired host, a tag no host can have, a short reason and a bad date, writing nothing" do
      retired = host!("vm-02").tap { |h| h.retire!(actor: operator) }
      problems = {
        {} => :target, { host_id: host.id, tag: "web" } => :target, { host_id: 0 } => :target, { host_id: "1; DROP" } => :target, { host_id: retired.id } => :target,
        { tag: "no/slash" } => :target, { tag: "web", reason: "short" } => :reason, { tag: "web", reason: "x" * 1_001 } => :reason,
        { tag: "web", expires_on: today - 1 } => :expires_on, { tag: "web", expires_on: today + 366 } => :expires_on, { tag: "web", expires_on: "2026-02-31" } => :expires_on,
        { tag: "web", expires_on: "" } => :expires_on
      }
      expect { problems.each { |params, field| expect(record!(**params).errors.keys).to eq([ field ]), params.inspect } }.not_to change { [ CisException.count, AuditEntry.where("action LIKE 'rule.exception%'").count ] }
      expect(record!(tag: "web", expires_on: today + 366).errors[:expires_on]).to eq("Pick a date up to #{(today + 365).strftime('%-d %B %Y')}, one year from today.")
    end

    it "keeps to the setting's limit" do
      allow(described_class).to receive(:max_days).and_return(30)
      expect(record!(tag: "web", expires_on: today + 31).errors[:expires_on]).to eq("Pick a date up to #{(today + 30).strftime('%-d %B %Y')}, 30 days from today.")
      expect(record!(tag: "web", expires_on: today + 30)).to be_saved
    end

    it "takes a tag as hosts store it, and keeps one current exception for a rule and place" do
      expect(exception!(tag: " Web Servers ").tag).to eq("web-servers")
      expect(record!(tag: "web-servers").errors[:target]).to start_with("This check already has an exception there.")
      expect(record!(tag: "web-servers", rule: rules["low"].first)).to be_saved
    end

    it "asks for the second factor past 10 in 15 minutes, by operator, and never from the command line" do
      9.times { |i| exception!(tag: "t#{i}") }
      old_exception!(tag: "older", created_at: 16.minutes.ago, expires_on: today + 5)
      expect(described_class.step_up_needed?(operator)).to be(false)
      exception!(tag: "t9")
      expect(described_class.step_up_needed?(operator)).to be(true)
      expect(record!(tag: "t10").errors.keys).to eq([ :second_factor_code ])
      expect(CisException.where(tag: "t10")).not_to exist
      expect(record!(tag: "t10", stepped_up: true)).to be_saved
      expect(record!(tag: "t11", actor: create(:operator))).to be_saved
      expect(record!(tag: "t12", actor: Audit::SYSTEM)).to be_saved
    end
  end

  describe "changing and ending one" do
    let(:host) { host!("vm-01", medium_0: "fail") }

    it "changes the reason and the last day, within the limit from the day it was made" do
      exception = old_exception!(host:, created_at: 100.days.ago, expires_on: today + 3)
      expect(exception).to be_due
      last = exception.created_at.to_date + 365
      expect(described_class.change!(exception, actor: operator, params: { reason: exception.reason, expires_on: (last + 1).iso8601 }).errors[:expires_on])
        .to eq("Pick a date up to #{last.strftime('%-d %B %Y')}, one year from #{exception.created_at.to_date.strftime('%-d %B %Y')}, when it was made.")
      expect(described_class.change!(exception, actor: operator, params: { reason: exception.reason, expires_on: exception.expires_on.iso8601 }).errors[:base]).to start_with("Nothing changed")
      expect(described_class.change!(exception, actor: operator, params: { reason: exception.reason, expires_on: last.iso8601 })).to be_saved
      expect(AuditEntry.order(:id).last).to have_attributes(action: "rule.exception_changed", changeset: { "exception_id" => exception.id, "host_id" => host.id, "until" => [ (today + 3).iso8601, last.iso8601 ] })
      # Past its own limit it takes a new one, counted from today.
      expect(described_class.replace!(exception, actor: operator, params: { reason: exception.reason, expires_on: (today + 365).iso8601 })).to be_saved
    end

    it "corrects the reason of one made before the limit was lowered, and keeps its last day" do
      exception = exception!(host_id: host.id, expires_on: today + 365)
      allow(described_class).to receive(:max_days).and_return(30)
      expect(described_class.change!(exception, actor: operator, params: { reason: "A better reason than before.", expires_on: (today + 365).iso8601 })).to be_saved
      expect(described_class.change!(exception, actor: operator, params: { reason: "A better reason than before.", expires_on: (today + 364).iso8601 }).errors).to have_key(:expires_on)
      expect(exception.reload).to have_attributes(reason: "A better reason than before.", expires_on: today + 365)
    end

    it "ends one, once" do
      exception = exception!(host_id: host.id)
      expect(described_class.end!(exception, actor: operator)).to be_saved
      CisExceptions::Recount.drain!
      expect(excepted(host)).to eq([ 0, 0, 0, 0 ])
      expect(AuditEntry.order(:id).last).to have_attributes(action: "rule.exception_ended", actor_id: operator.id)
      expect(described_class.end!(exception, actor: operator).errors[:base]).to eq("This exception has already ended (ended by an operator).")
      expect(record!(host_id: host.id)).to be_saved
    end

    it "lets a new one take the place of one past its last day, before the hourly job has ended it" do
      exception = old_exception!(host:, created_at: 40.days.ago, expires_on: today - 1)
      expect(record!(host_id: host.id)).to be_saved
      expect(exception.reload.ended_why).to eq("expired")
    end

    it "never revives one past its last day: it expires there and then" do
      exception = old_exception!(host:, created_at: 40.days.ago, expires_on: today - 1)
      outcome = described_class.change!(exception, actor: operator, params: { reason: exception.reason, expires_on: (today + 5).iso8601 })
      expect(outcome.errors[:base]).to start_with("It passed its last day")
      expect(exception.reload).to have_attributes(ended_why: "expired", ended_by: nil)
      expect(AuditEntry.order(:id).last).to have_attributes(action: "rule.exception_expired", actor_type: "system")
    end

    it "keeps what was excepted, and every row, whatever writes it" do
      exception = exception!(host_id: host.id)
      refused = ->(message, &block) { expect { CisException.transaction(requires_new: true, &block) }.to raise_error(ActiveRecord::StatementInvalid, /#{message}/) }
      { severity: "critical", tag: "web", created_by_id: nil, cis_rule_id: rules["low"].first.id }.each { |column, value| refused.("never change") { exception.update_columns(column => value) } }
      refused.("never deleted") { exception.delete }
      refused.("expires_within_limit") { exception.update_columns(expires_on: exception.created_at.to_date + 366) }
      described_class.end!(exception, actor: operator)
      refused.("cannot change") { exception.update_columns(ended_at: nil, ended_why: nil) }
    end
  end

  describe CisExceptionExpiryJob do
    it "ends what passed its last day or lost its host, and leaves the rest" do
      host, gone = host!("vm-01", tags: %w[web], medium_0: "fail", low_0: "fail"), host!("vm-02", medium_0: "fail")
      last_day = old_exception!(tag: "web", created_at: 30.days.ago, expires_on: today)
      past = old_exception!(host:, rule: rules["low"].first, created_at: 30.days.ago, expires_on: today - 1)
      retired = exception!(host_id: gone.id)
      # What the summary held yesterday, while it was in force.
      CisExceptionHost.insert({ host_id: host.id, cis_exception_id: past.id, cis_rule_id: past.cis_rule_id })
      HostComplianceSummary.where(host_id: host.id).update_all(cis_excepted_low: 1)
      gone.retire!(actor: operator)
      expect(CisException.listed).to eq([ last_day ]) # the others are left out before the job ends them

      expect { expect(described_class.perform_now).to eq(2) }.to have_enqueued_job(CisExceptionRecountJob).at_least(:once)
      expect([ last_day, past, retired ].map { |e| e.reload.ended_why }).to eq([ nil, "expired", "retired" ])
      expect(AuditEntry.where(action: %w[rule.exception_expired rule.exception_ended]).order(:id).pluck(:action, :actor_type)).to eq([ %w[rule.exception_expired system], %w[rule.exception_ended system] ])
      expect(CisExceptionRecountJob.perform_now).to eq(1)
      expect(excepted(host)).to eq([ 0, 0, 1, 0 ])
      expect(described_class.perform_now).to eq(0)
      expect_counts_right
    end

    it "expires a suspended one too" do
      exception = old_exception!(tag: "web", created_at: 30.days.ago, expires_on: today - 1)
      exception.update!(suspended_at: 2.days.ago, suspended_severity: "high")
      described_class.perform_now
      expect(exception.reload.ended_why).to eq("expired")
    end
  end

  describe CisExceptions::Recount do
    it "says the hosts are not counted until the queue is worked through, and works in batches" do
      stub_const("CisExceptions::Recount::BATCH_SIZE", 2)
      hosts = Array.new(5) { |i| host!("vm-#{i}", tags: %w[web], medium_0: "fail") }
      exception = record!(tag: "web").exception
      expect(CisExceptionHost.counts_by_exception([ exception.id ])).to eq(exception.id => nil)
      expect(described_class.queued?).to be(true)
      expect(described_class.drain!).to eq(5)
      expect(CisExceptionHost.counts_by_exception([ exception.id ])).to eq(exception.id => 5)
      expect(hosts.map { |host| excepted(host)[2] }).to all(eq(1))
      expect(described_class.queued?).to be(false)
    end

    it "recounts a host of several exceptions once" do
      host!("vm-01", tags: %w[web], medium_0: "fail", low_0: "fail")
      record!(tag: "web")
      record!(tag: "web", rule: rules["low"].first)
      expect(described_class.drain!).to eq(1)
      expect_counts_right
    end

    it "keeps an exception queued again while it was recounted" do
      exception = record!(tag: "web").exception
      ended = false
      allow(described_class).to receive(:host_ids).and_wrap_original do |original, *args|
        original.call(*args).tap { ended ||= CisExceptions.end!(exception, actor: operator) }
      end
      described_class.drain!
      expect(described_class).to have_received(:host_ids).twice
      expect(described_class.queued?).to be(false)
    end
  end
end
