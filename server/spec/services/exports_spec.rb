require "rails_helper"

# Exports as a whole (EXPORT-CSV #556, FR-6.7, ADR 0047): written in slices by jobs that can stop anywhere, limited, audited and
# deleted after a day. What each kind holds is in spec/services/exports/sources_spec.rb.
RSpec.describe Exports do
  include ActiveJob::TestHelper

  let(:operator) { create(:operator) }

  def hosts!(count) = Array.new(count) { |i| create(:host, name: "Host #{i}", hostname: "vm-#{i}.example.lan") }
  def request!(kind = "hosts", filters = {}, file_format: "csv") = described_class.request!(kind:, file_format:, filters:, operator:)

  it "writes a file in slices, one job after another, that is one gzip stream" do
    hosts = hosts!(5)
    stub_const("Exports::Hosts::SIZE", 2)
    stub_const("ExportJob::SLICE_SECONDS", 0)
    export = perform_enqueued_jobs(only: ExportJob) { request! }
    expect(export).to have_attributes(state: "queued", title: "Hosts", expires_at: nil)
    expect(performed_jobs.count { |job| job["job_class"] == "ExportJob" }).to be >= 3
    export.reload
    expect(export).to have_attributes(state: "done", chunk_count: 3, row_count: 5, position: nil)
    expect(export.expires_at).to be_within(1.minute).of(24.hours.from_now)
    rows = csv_hashes(export_text(export))
    expect(rows.pluck("host")).to eq(hosts.map(&:name))
    expect(rows.first.keys).to eq(Exports::Hosts::COLUMNS)
  end

  it "waits behind every other job" do
    expect { request! }.to have_enqueued_job(ExportJob).on_queue("default").at_priority(ExportJob::PRIORITY)
  end

  it "makes a file of no rows, with its header" do
    export = export!("hosts", { "q" => "nobody" }, file_format: "csv", operator:)
    expect(export_text(export)).to eq("#{Exports::Hosts::COLUMNS.join(',')}\r\n")
    expect(export_text(export!("hosts", { "q" => "nobody" }, operator:))).to eq("")
  end

  it "goes on where a stopped job left off, and drops the batch of a second job" do
    hosts!(4)
    stub_const("Exports::Hosts::SIZE", 2)
    export = request!
    first = Exports::Writer.new(Export.find(export.id))
    first.write_batch
    second = Exports::Writer.new(Export.find(export.id))
    late = Exports::Writer.new(Export.find(export.id))
    second.write_batch
    late.write_batch
    expect([ first, second, late ].map(&:ended?)).to eq([ false, true, true ])
    expect(csv_hashes(export_text(export.reload)).pluck("host")).to eq([ "Host 0", "Host 1", "Host 2", "Host 3" ])
  end

  it "is named for when its reading began" do
    travel_to(Time.utc(2026, 12, 28, 4, 5)) { hosts!(1) }
    export = travel_to(Time.utc(2026, 12, 28, 4, 6)) { request!("hosts", { "status" => "pending" }) }
    travel_to(Time.utc(2026, 12, 28, 5, 7)) { described_class.write(export, seconds: 60) }
    expect(export.reload.file_name).to eq("hosts-filtered-2026-12-28-0507Z.csv")
  end

  describe "limits" do
    it "has at most 3 unfinished exports an operator" do
      3.times { request! }
      expect { request! }.to raise_error(Exports::Busy)
      expect(Export.count).to eq(3)
      expect { described_class.request!(kind: "hosts", file_format: "csv", filters: {}, operator: create(:operator)) }.to change(Export, :count).by(1)
      Exports.write(Export.first, seconds: 60)
      expect { request! }.to change(Export, :count).by(1)
    end

    it "keeps the newest 10 that ended" do
      exports = Array.new(10) { export!("exceptions", operator:) }
      request!
      expect(Export.where(id: exports.first(1))).to be_empty
      expect(Export.where(id: exports.drop(1)).count).to eq(9)
      expect(ExportChunk.where(export_id: exports.first.id)).to be_empty
    end

    it "makes no file that would be too large, rather than part of one" do
      hosts!(3)
      stub_const("Exports::Hosts::SIZE", 1)
      export = request!
      Exports::Writer.new(export).write_batch
      stub_const("Exports::MAX_BYTES", export.reload.byte_size + 10)
      expect(described_class.write(export, seconds: 60)).to be(false)
      expect(export.reload).to have_attributes(state: "failed", failure: "too_large", byte_size: 0)
      expect(export.chunks).to be_empty
    end
  end

  describe "the end" do
    it "deletes a file after 24 hours, with its slices" do
      export = export!("hosts", operator:)
      travel_to(23.hours.from_now) { ExportPruneJob.perform_now }
      expect(Export.exists?(export.id)).to be(true)
      travel_to(25.hours.from_now) { ExportPruneJob.perform_now }
      expect(Export.exists?(export.id)).to be(false)
      expect(ExportChunk.count).to eq(0)
    end

    it "fails an export that no longer moves" do
      export = request!
      travel_to(2.hours.from_now) do
        ExportPruneJob.perform_now
        expect(export.reload).to have_attributes(state: "failed", failure: "stopped")
      end
    end

    it "fails an export whose job failed every retry, and keeps the job as failed" do
      export = request!
      allow(FleetList).to receive(:new).and_raise("boom")
      job = ExportJob.new(export.id)
      job.exception_executions["[StandardError]"] = ApplicationJob::ATTEMPTS - 2
      job.perform_now # an attempt is left
      expect(export.reload).to be_unfinished
      expect { job.perform_now }.to raise_error("boom")
      expect(export.reload).to have_attributes(state: "failed", failure: "error")
    end

    it "has nothing to do for one that is gone" do
      expect { ExportJob.perform_now(0) }.not_to raise_error
      export = request!
      Export.where(id: export.id).delete_all
      expect(described_class.fail!(export, "error")).to be(false)
    end
  end

  it "audits each export with what is in it" do
    export = request!("hosts", { "status" => "stale", "nonsense" => "x", "tag" => "" })
    entry = AuditEntry.where(action: Audit::Actions::EXPORT_REQUESTED).sole
    expect(entry).to have_attributes(actor_type: "operator", actor_id: operator.id, target_type: "Export", target_id: export.id)
    expect(entry.changeset).to eq("export" => "Hosts", "format" => "csv", "filters" => { "status" => "stale" })
  end
end
