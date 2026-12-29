require "rails_helper"

# Setting how many days a finding with a fix may stay open (SLA-POLICY #551, ADR 0051): what is refused, the audit entry, that a
# change is a new row, and what the triggers cost without a policy.
RSpec.describe Deadlines do
  def policy(days, tag_days = {}, actor: Audit::SYSTEM) = described_class.set_policy!(days:, tag_days:, actor:)

  it "has no policy until one is set, and no default" do
    expect(DeadlinePolicy.current).to be_nil
    expect { policy({}) }.to raise_error(Deadlines::Invalid, /at least one/)
    expect(described_class.turn_off!(actor: Audit::SYSTEM)).to be(false)
    expect(DeadlinePolicy.count).to eq(0)
  end

  it "refuses what is no number of days, no term, no tag, and a tag that gives more time" do
    { [ { critical: 0 }, {} ] => /critical needs a whole number of days from 1 to 365/, [ { critical: 366 }, {} ] => /1 to 365/, [ { critical: "7.5" }, {} ] => /whole number/, [ { critical: nil }, {} ] => /whole number/,
      [ { urgent: 3 }, {} ] => /"urgent" is not one of known_exploited, critical/, [ { high: 30 }, { "Prod!" => { high: 3 } } ] => /"Prod!" is not a tag/,
      [ { high: 30 }, { "prod" => {} } ] => /tag prod has no days/, [ { high: 30 }, { "prod" => { high: 30 } } ] => /tag prod: high must be shorter than the 30 days/,
      [ { high: 30 }, (1..21).to_h { |i| [ "t#{i}", { high: 3 } ] } ] => /at most 20 tags/ }.each do |(days, tag_days), message|
      expect { policy(days, tag_days) }.to raise_error(Deadlines::Invalid, message)
    end
    expect([ DeadlinePolicy.count, AuditEntry.where("action LIKE 'deadline_policy.%'").count, DeadlineQueueEntry.count ]).to eq([ 0, 0, 0 ])
  end

  it "records each change as a new policy, audited with the days before and after, and nothing for the same days" do
    operator = create(:operator)
    host = enrolled_host.first
    first = policy({ "critical" => "15", "high" => 30 }, actor: operator)
    expect(first).to have_attributes(active: true, days: { "critical" => 15, "high" => 30 }, created_by: operator)
    expect(DeadlineQueueEntry.pluck(:host_id)).to eq([ host.id ])
    expect(policy({ high: 30, critical: 15 })).to be_nil
    second = policy({ critical: 10 }, { "prod" => { "critical" => 3, "low" => 60 } })
    expect(described_class.turn_off!(actor: Audit::SYSTEM)).to be(true)
    expect(DeadlinePolicy.current).to be_nil
    expect(AuditEntry.where("action LIKE 'deadline_policy.%'").order(:id).map { |entry| [ entry.action, entry.actor_type, entry.changeset ] }).to eq([
      [ "deadline_policy.set", "operator", { "days" => [ {}, { "critical" => 15, "high" => 30 } ], "tag_days" => [ {}, {} ] } ],
      [ "deadline_policy.set", "system", { "days" => [ { "critical" => 15, "high" => 30 }, { "critical" => 10 } ], "tag_days" => [ {}, { "prod" => { "critical" => 3, "low" => 60 } } ] } ],
      [ "deadline_policy.turned_off", "system", { "days" => [ { "critical" => 10 }, {} ], "tag_days" => [ { "prod" => { "critical" => 3, "low" => 60 } }, {} ] } ]
    ])
    expect(first.reload.days).to eq("critical" => 15, "high" => 30)
    expect { DeadlinePolicy.transaction(requires_new: true) { second.update!(days: { "critical" => 90 }) } }.to raise_error(ActiveRecord::StatementInvalid, /append-only/)
    expect { DeadlinePolicy.transaction(requires_new: true) { second.destroy! } }.to raise_error(ActiveRecord::StatementInvalid, /append-only/)
  end

  it "takes the shorter of the severity's days and those of a known exploited flaw, and the shortest of the host's tags" do
    policy({ known_exploited: 7, critical: 5, medium: 90 }, { "prod" => { "medium" => 30 }, "edge" => { "medium" => 20, "low" => 60 } })
    term = ->(severity, known_exploited: false, tags: []) { DeadlinePolicy.current.term_for(tags:, severity:, known_exploited:)&.to_h&.values }
    expect(term.("critical", known_exploited: true)).to eq([ "critical", 5, nil ])
    expect(term.("medium", known_exploited: true)).to eq([ "known_exploited", 7, nil ])
    expect(term.("medium")).to eq([ "medium", 90, nil ])
    expect(term.("unknown")).to eq([ "medium", 90, nil ])
    expect(term.("medium", tags: %w[web prod edge])).to eq([ "medium", 20, "edge" ])
    expect(term.("low")).to be_nil
    expect(term.("low", tags: %w[edge])).to eq([ "low", 60, "edge" ])
  end

  describe "the triggers" do
    let(:host) { enrolled_host.first }

    it "queue nothing without a policy, and each change that can move a deadline with one" do
      finding = findings!(host, "high", rule: "F1").first
      host.update!(tags: %w[prod])
      expect(DeadlineQueueEntry.count).to eq(0)
      policy({ high: 30 })
      queued = lambda do |&change|
        DeadlineQueueEntry.delete_all
        change.call
        DeadlineQueueEntry.pluck(:host_id, :kind).flatten
      end
      expect(queued.call { finding.advisory.update!(severity: "critical") }).to eq([ host.id, DeadlineQueueEntry::MOVED ])
      expect(queued.call { finding.advisory.update!(summary: "Another text") }).to eq([])
      expect(queued.call { host.update!(tags: %w[web]) }).to eq([ host.id, DeadlineQueueEntry::MOVED ])
      expect(queued.call { host.update!(notes: "Moved") }).to eq([])
      expect(queued.call { finding.update!(kev: true) }).to eq([ host.id, DeadlineQueueEntry::MOVED ])
      expect(queued.call { finding.update!(last_fixed_version: "9.9") }).to eq([])
      expect(queued.call { findings!(host, "low", rule: "L5") }).to eq([])
      expect(queued.call { finding.update!(state: "resolved", resolution: "fixed", resolved_at: Time.current, bucket: nil, bucket_rule: nil, kev: nil) }).to eq([ host.id, DeadlineQueueEntry::CHANGED ])
    end
  end
end
