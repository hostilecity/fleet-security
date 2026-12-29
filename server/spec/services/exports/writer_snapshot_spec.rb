require "rails_helper"

# What a row says of a finding and of its host is from one moment (S2 of the review of #639, ADR 0047). Runs outside the test
# transaction, so an evaluation can commit on another connection in the middle of a batch.
RSpec.describe Exports::Writer do
  self.use_transactional_tests = false

  before { allow(CisEvaluationJob).to receive(:perform_later) }

  after do
    ActiveRecord::Base.connection.execute("SET session_replication_role = replica") # hosts and audit are protected
    [ VulnerabilityFinding, HostVulnerabilityEvaluation, HostLiveness, AgentCredential, EnrollmentToken, HostComplianceSummary ].each { |model| model.where(host_id: @host.id).delete_all }
    ExportChunk.delete_all
    Export.delete_all
    Advisory.delete_all
    AuditEntry.where(target_type: %w[Host Export]).delete_all
    Operator.where(id: @operator.id).delete_all
    Host.where(id: @host.id).delete_all
  ensure
    ActiveRecord::Base.connection.execute("SET session_replication_role = DEFAULT")
  end

  it "reads a batch in one snapshot, whatever is evaluated meanwhile" do
    @host, @operator = enrolled_host(hostname: "export-race.example.lan").first, create(:operator)
    vulns_evaluated!(@host)
    finding = findings!(@host, "critical", rule: "F1").sole
    before = HostVulnerabilityEvaluation.find_by!(host_id: @host.id).evaluated_at
    allow(Exports::Evidence).to receive(:load).and_wrap_original do |load, *ids|
      Thread.new do
        ActiveRecord::Base.connection_pool.with_connection do
          VulnerabilityFinding.where(id: finding.id).update_all(state: "resolved", resolution: "fixed", resolved_at: Time.current, bucket: nil, bucket_rule: nil, kev: nil)
          HostVulnerabilityEvaluation.where(host_id: @host.id).update_all(evaluated_at: 1.hour.from_now)
        end
      end.join
      load.call(*ids)
    end
    row = export_rows(export!("findings", operator: @operator)).first
    expect(row).to include("finding_id" => finding.id, "state" => "open", "host_evaluated_at" => before.utc.iso8601)
  end
end
