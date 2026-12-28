require "rails_helper"

# Owner, environment, criticality and internet exposure of a host (ASSET-CONTEXT #558, FR-6.8): the values, their audit, and
# the copies the lists filter by.
RSpec.describe AssetContext do
  let(:actor) { create(:operator) }
  let(:host) { create(:host, hostname: "vm-01.example.lan") }
  let(:full) { { "owner" => "Platform Team", "environment" => "production", "criticality" => "critical", "internet_exposed" => true } }

  def summary(host) = HostComplianceSummary.find(host.id)

  def edits(host) = AuditEntry.for_target(host).where(action: Audit::Actions::HOST_EDITED).chronological.to_a

  describe "the values" do
    it "are not set on a new host, in its summary too: never low, never false" do
      expect(host.reload.attributes.slice(*described_class::ATTRIBUTES).values).to all(be_nil)
      expect(summary(host)).to have_attributes(owner_key: nil, environment: nil, criticality: nil, internet_exposed: nil)
    end

    it "are normalised as they are stored: an owner squished, an environment as a tag, a blank as not set" do
      expect(build(:host, owner: "  Platform \n Team ", environment: " Pre Production ")).to have_attributes(owner: "Platform Team", environment: "pre-production")
      expect(build(:host, owner: " ", environment: "", criticality: "", internet_exposed: "")).to have_attributes(owner: nil, environment: nil, criticality: nil, internet_exposed: nil)
    end

    it "stores an owner composed, and refuses one that looks blank or like not set" do
      host.set_context!({ owner: "Ame\u0301lie" }, actor:)
      expect(host.owner).to eq("Am\u00e9lie")
      [ "\u200b", "not\u200b set", "\u202eWeb", "Web\u009b", "\u3164", "\u2800" ].each { |owner| expect(build(:host, owner:)).not_to be_valid, owner.dump }
      [ "Zo\u00eb", "\u904b\u7528", "ops@example.com" ].each { |owner| expect(build(:host, owner:)).to be_valid, owner }
    end

    it "refuses what no host may have, in the model and in the database" do
      { owner: [ "a" * 101, "a\u0007b", "Not set", "not_set" ], environment: [ "a" * 33, "prod/eu", "not set", "not_set" ], criticality: [ "urgent", "LOW", "not_set" ] }.each do |name, values|
        values.each { |value| expect(build(:host, name => value)).not_to be_valid, "#{name} #{value.inspect}" }
      end
      host
      { owner: [ "", "Not Set", "a" * 101 ], environment: [ "", "Prod", "not_set", "prod\nx" ], criticality: [ "", "urgent" ] }.each do |name, values|
        values.each do |value|
          expect { Host.transaction(requires_new: true) { Host.where(id: host.id).update_all(name => value) } }.to raise_error(ActiveRecord::StatementInvalid), "#{name} #{value.inspect}"
        end
      end
    end
  end

  describe "Host.register! and Host#set_context!" do
    it "records what a new host is created with, and only what was set" do
      entry = AuditEntry.for_target(Host.register!({ name: "VM", hostname: "vm-02.example.lan", criticality: "high", internet_exposed: false }, actor:)).sole
      expect(entry.changeset).to include("criticality" => [ nil, "high" ], "internet_exposed" => [ nil, false ])
      expect(entry.changeset.keys).not_to include("owner", "environment")
    end

    it "sets the fields given, leaves the others, clears with nil, and audits each change once with the actor" do
      expect(host.set_context!(full, actor:)).to be(true)
      expect(host.set_context!({ criticality: "low", internet_exposed: nil }, actor:)).to be(true)
      expect(host.reload).to have_attributes(owner: "Platform Team", environment: "production", criticality: "low", internet_exposed: nil)
      expect(edits(host).map(&:changeset)).to eq([ full.transform_values { |value| [ nil, value ] }, { "criticality" => %w[critical low], "internet_exposed" => [ true, nil ] } ])
      expect(edits(host).map { |entry| [ entry.actor_type, entry.actor_id ] }.uniq).to eq([ [ "operator", actor.id ] ])
    end

    it "writes nothing when nothing changes, and touches no other field" do
      host.set_context!(full, actor:)
      expect { expect(host.set_context!({ owner: " Platform Team ", notes: "x", enrollment_state: "active" }, actor:)).to be(false) }.not_to change(AuditEntry, :count)
      expect(host.reload).to have_attributes(notes: nil, enrollment_state: "pending")
    end

    it "keeps a retired host as it was, also when it was retired since it was read" do
      stale = Host.find(host.id)
      host.retire!(actor:)
      expect { stale.set_context!(full, actor:) }.to raise_error(Host::Retired)
      expect(host.reload.owner).to be_nil
    end

    it "commits no change without its entry when the caller swallows the failure" do
      Host.transaction do
        host.set_context!(full, actor: build(:host)) # an unsaved actor: Audit.record raises
      rescue ArgumentError
        nil
      end
      expect(host.reload.owner).to be_nil
    end
  end

  describe "the summary's copies (ADR 0026)" do
    it "follow every change, plain SQL too, and a rebuild finds no drift" do
      host.set_context!(full, actor:)
      expect(summary(host)).to have_attributes(owner_key: "platform team", environment: "production", criticality: "critical", internet_exposed: true)
      Host.where(id: host.id).update_all(owner: nil, internet_exposed: false)
      expect(summary(host)).to have_attributes(owner_key: nil, environment: "production", internet_exposed: false)
      expect(HostComplianceSummary.drift).to be_empty
      expect { HostComplianceSummary.rebuild! }.not_to change { summary(host).attributes }
    end

    it "changes no score, count or tier" do
      before = summary(host).attributes.except("owner_key", "environment", "criticality", "internet_exposed")
      host.set_context!(full, actor:)
      expect(summary(host).attributes.except("owner_key", "environment", "criticality", "internet_exposed")).to eq(before)
    end
  end

  describe ".filter" do
    let(:rows) { HostComplianceSummary.from("host_compliance_summaries summaries") }

    def found(values) = described_class.filter(rows, values).pluck("summaries.host_id")

    it "finds each value, an owner in any case, and the hosts with none apart from low and false" do
      low = create(:host, owner: "Web", environment: "lab", criticality: "low", internet_exposed: false)
      host.set_context!(full, actor:)
      unset = create(:host)
      expect(found("owner" => "PLATFORM team")).to eq([ host.id ])
      expect(found("environment" => "lab")).to eq([ low.id ])
      expect(found("criticality" => "low")).to eq([ low.id ])
      expect(found("internet_exposed" => false)).to eq([ low.id ])
      expect(found("internet_exposed" => true, "criticality" => "low")).to eq([])
      described_class::ATTRIBUTES.each { |name| expect(found(name => nil)).to eq([ unset.id ]), name }
      expect { found("tags" => "x") }.to raise_error(ArgumentError)
    end
  end

  describe ".set_for_tag!" do
    it "sets every host in the fleet with the tag, one entry for each that changes, and says how many" do
      first, second = Array.new(2) { create(:host, tags: %w[edge]) }
      second.set_context!({ internet_exposed: true }, actor:)
      retired = create(:host, :retired, tags: %w[edge])
      other = create(:host, tags: %w[lab])
      expect(described_class.set_for_tag!("Edge", { internet_exposed: true }, actor:)).to have_attributes(hosts: 2, changed: 1)
      expect([ first, second, retired, other ].map { |h| h.reload.internet_exposed }).to eq([ true, true, nil, nil ])
      expect(edits(first).size).to eq(1)
      expect(described_class.set_for_tag!("nowhere", { internet_exposed: true }, actor:)).to have_attributes(hosts: 0, changed: 0)
    end

    # Review of #636: such a host stopped the run after the first, and the task said nothing had changed.
    it "sets a host whose other fields break a rule of the model, and the hosts after it" do
      hosts = Array.new(3) { create(:host, tags: %w[edge]) }
      Host.where(id: hosts.second.id).update_all(description: "a\u0007b")
      expect(described_class.set_for_tag!("edge", { criticality: "high" }, actor:)).to have_attributes(hosts: 3, changed: 3)
      expect(hosts.map { |h| h.reload.criticality }.uniq).to eq(%w[high])
      expect { hosts.second.set_context!({ criticality: "urgent" }, actor:) }.to raise_error(ActiveRecord::RecordInvalid)
    end

    it "changes no host when a value is not valid" do
      tagged = create(:host, tags: %w[edge])
      expect { described_class.set_for_tag!("edge", { owner: "Web", criticality: "urgent" }, actor:) }
        .to raise_error(ActiveRecord::RecordInvalid) { |error| expect(error.record.errors.attribute_names).to eq([ :criticality ]) }
      expect(tagged.reload.owner).to be_nil
    end
  end
end
