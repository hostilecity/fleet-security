require "rails_helper"

# CIS failures and their exceptions (FR-6.5, FR-6.6, ADR 0042 and 0044): silent while one covers the failure, told when none
# does any more and the check still fails.
RSpec.describe Alerts::CisFailures do
  include ActiveJob::TestHelper

  let(:host) { enrolled_host(hostname: "vm-01.example.lan").first.tap { |host| record_inventory(host) } }
  let!(:rule) { define_cis_rules(cis_rule_hash(severity: "medium")).sole }

  before { alert_rule }

  def evaluate(value, on: host)
    record_config(on, { "sshd.permitrootlogin" => ok_fact(value) })
    CisEvaluation.evaluate!([ on.id ])
  end

  def fail_again(on: host) = %w[no yes].each { |value| evaluate(value, on:) }

  def except(days: 9, now: Time.current, **target)
    outcome = CisExceptions.record!(rule:, actor: Audit::SYSTEM, params: { **target, reason: "Root signs in here by design.", expires_on: (now.to_date + days).iso8601 }, now:)
    expect(outcome.errors).to eq({})
    CisExceptions::Recount.drain!
    outcome.exception
  end

  def end!(exception) = CisExceptions.end!(exception, actor: Audit::SYSTEM).tap { CisExceptions::Recount.drain! }
  def told = alert_events(Alerts::CIS_FAILED)
  def failure(on = host) = [ on.id, rule.id.to_s ]

  it "tells nothing while an exception in force covers the failure, which still fails" do
    except(tag: "elsewhere")
    except(host_id: host.id)
    fail_again
    expect(CisResult.sole.result).to eq("fail")
    expect(told).to eq([])
  end

  it "tells it when the exception ends, once" do
    exception = except(host_id: host.id)
    fail_again
    end!(exception)
    expect(told).to eq([ failure ])
    expect(AlertEvent.sole.severity).to eq(2)
    described_class.tell_uncovered!([ exception.id ]) # the job, run again
    CisEvaluation.evaluate!([ host.id ])
    expect(AlertEvent.count).to eq(1)
  end

  it "says in the message how many of a check's failures came from an exception's end" do
    other = enrolled_host(hostname: "vm-02.example.lan").first.tap { |one| record_inventory(one) }
    exception = except(host_id: host.id)
    fail_again
    fail_again(on: other)
    end!(exception)
    expect(dispatched_alerts.sole["subjects"].sole).to include("event_count" => 2, "exception_ended_count" => 1)
    travel(1.hour) do
      fail_again
      expect(dispatched_alerts.sole["subjects"].sole.keys).not_to include("exception_ended_count", "exception_ended")
    end
  end

  it "tells again what was told before the exception was made, and nothing that passes by then" do
    evaluate("no")
    evaluate("yes")
    expect(AlertEvent.count).to eq(1)
    exception = travel(1.minute) { except(host_id: host.id) }
    travel(2.minutes) { end!(exception) }
    expect(AlertEvent.order(:id).pluck(:cleared_at).map(&:nil?)).to eq([ false, true ])

    again = travel(3.minutes) { except(host_id: host.id) }
    travel(4.minutes) do
      evaluate("no")
      end!(again)
    end
    expect(AlertEvent.uncleared).to be_empty
  end

  it "tells it when the exception passes its last day, once though an evaluation told it before the hourly job" do
    other = enrolled_host(hostname: "vm-02.example.lan").first
    cis_results!(other, rule => "fail")
    [ host, other ].each { |one| except(host_id: one.id, days: 1, now: 2.days.ago) } # its last day was yesterday
    fail_again
    expect(told).to eq([ failure ])
    CisExceptionExpiryJob.perform_now
    CisExceptions::Recount.drain!
    expect(CisException.current).to be_empty
    expect(told).to match_array([ failure, failure(other) ])
  end

  it "tells it at the new severity when a higher one suspends the exception, and not again when that one ends" do
    exception = except(host_id: host.id)
    fail_again
    CisRule.with_write_lock { CisRule.define!(CisRules::Definition.from_h(cis_rule_hash(severity: "critical")), actor: Audit::SYSTEM) }
    CisExceptions::Recount.drain!
    expect(told).to eq([ failure ])
    expect(AlertEvent.sole.severity).to eq(4)
    end!(exception.reload)
    expect(AlertEvent.count).to eq(1)
  end

  it "tells nothing that another exception covers, or that was replaced, or on a host that is retired" do
    host.edit!({ tags: %w[web] }, actor: Audit::SYSTEM)
    first = except(host_id: host.id)
    second = except(tag: "web")
    fail_again
    end!(first)
    CisExceptions.replace!(second, actor: Audit::SYSTEM, params: { reason: "Root still signs in here.", expires_on: 20.days.from_now.to_date.iso8601 })
    CisExceptions::Recount.drain!
    expect(told).to eq([])

    host.retire!(actor: Audit::SYSTEM)
    end!(CisException.current.sole)
    expect(told).to eq([])
  end

  it "leaves alone a failure above the exception's severity, which was told when it came" do
    exception = except(host_id: host.id)
    allow(CisExceptions::Lifecycle).to receive(:severity_raised!) # as an older server version edits a rule
    CisRule.with_write_lock { CisRule.define!(CisRules::Definition.from_h(cis_rule_hash(severity: "critical")), actor: Audit::SYSTEM) }
    fail_again
    expect(told).to eq([ failure ])
    end!(exception.reload)
    expect(AlertEvent.count).to eq(1)
  end

  it "reads nothing when no alert rule takes failures" do
    AlertRule.delete_all
    exception = except(host_id: host.id)
    fail_again
    expect(Host).not_to receive(:lock)
    expect(described_class.tell_uncovered!([ exception.id ])).to eq(0)
    end!(exception)
    expect(AlertEvent.count).to eq(0)
  end
end
