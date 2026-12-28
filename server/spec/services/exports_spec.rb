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
      expect { request! }.to raise_error(Exports::Refused, "busy")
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

    it "takes no more in all than the server's limit, and says so before and while it writes" do
      hosts!(2)
      export!("hosts")
      waiting = request!
      allow(described_class).to receive(:storage).and_return(Export.sum(:byte_size))
      expect { request! }.to raise_error(Exports::Refused, "full")
      described_class.write(waiting, seconds: 60)
      expect(waiting.reload).to have_attributes(state: "failed", failure: "no_room")
      Export.where(state: "done").delete_all
      expect(request!).to be_unfinished
    end

    it "refuses a file early when its first rows say that it would be too large" do
      hosts!(6)
      stub_const("Exports::Hosts::SIZE", 2)
      stub_const("Exports::Writer::JUDGED_FROM", 2)
      export = request!
      Exports::Writer.new(export).write_batch
      expect(export.reload).to have_attributes(row_count: 2, expected_rows: 6)
      stub_const("Exports::MAX_BYTES", export.byte_size * 1.5) # enough for a first batch, not for three of them
      early = request!
      Exports::Writer.new(early).write_batch
      expect(early.reload).to have_attributes(state: "failed", failure: "too_large", row_count: 0)
    end

    it "judges the rows of the largest kinds from their first batch" do
      host = enrolled_host(name: "Web").first
      findings!(host, "low", "high")
      rules = compliance_rules(1).values.flatten
      cis_results!(host, rules.first => "pass")
      expect(export!("findings").expected_rows).to eq(2)
      expect(export!("cis_results").expected_rows).to eq(rules.size)
      expect(export!("exceptions").expected_rows).to be_nil
    end

    # N1 of the review of #639: the second batch of one writer.
    it "stops at the limit in the middle of a slice, in one attempt" do
      hosts!(3)
      stub_const("Exports::Hosts::SIZE", 1)
      export = request!
      writer = Exports::Writer.new(export)
      writer.write_batch
      stub_const("Exports::MAX_BYTES", export.byte_size + 10)
      writer.write_batch
      expect(writer).to be_ended
      expect(export.reload.failure).to eq("too_large")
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

    # Solid Queue's own row of the export's job, as the worker that was killed left it, or still waiting.
    def job!(export, killed: false)
      job = SolidQueue::Job.create!(queue_name: "default", class_name: "ExportJob", active_job_id: export.reload.job_id)
      SolidQueue::FailedExecution.create!(job:, error: { "exception_class" => "SolidQueue::Processes::ProcessExitError", "message" => "signal 9", "backtrace" => [] }) if killed
      job
    end

    it "takes up an export whose worker was killed, within minutes, and finishes it" do
      hosts!(3)
      stub_const("Exports::Hosts::SIZE", 1)
      export = request!
      Exports::Writer.new(export).write_batch
      killed = job!(export, killed: true)
      travel_to(2.minutes.from_now) do
        expect { ExportPruneJob.perform_now }.to have_enqueued_job(ExportJob).with(export.id)
        expect(SolidQueue::Job.exists?(killed.id)).to be(false) # nothing for an operator to look at
        expect(export.reload).to have_attributes(state: "running", resumes: 1, chunk_count: 1)
        perform_enqueued_jobs(only: ExportJob)
      end
      expect(export.reload).to have_attributes(state: "done", row_count: 3, resumes: 0)
    end

    it "takes up one whose job never reached the queue, and gives up after 3 times without progress" do
      export = request!
      4.times { |i| travel_to((2 * (i + 1)).minutes.from_now) { ExportPruneJob.perform_now } }
      expect(export.reload).to have_attributes(state: "failed", failure: "stopped", resumes: 3)
      expect(Exports.request!(kind: "hosts", file_format: "csv", filters: {}, operator:)).to be_unfinished
    end

    it "leaves one alone whose job waits behind others, however long" do
      export = request!
      job!(export)
      travel_to(5.hours.from_now) { expect { ExportPruneJob.perform_now }.not_to have_enqueued_job(ExportJob) }
      expect(export.reload).to have_attributes(state: "queued", resumes: 0)
    end

    it "writes nothing in a job that another took over from" do
      hosts!(1)
      export = request!
      late = ExportJob.new(export.id)
      late.perform_now
      expect(export.reload.state).to eq("queued")
      done = export!("hosts")
      expect { Exports.queue(done) }.not_to have_enqueued_job
      allow_any_instance_of(ExportJob).to receive(:enqueue).and_return(false) # rubocop:disable RSpec/AnyInstance
      allow_any_instance_of(ExportJob).to receive(:enqueue_error).and_return(ActiveJob::EnqueueError.new("queue away")) # rubocop:disable RSpec/AnyInstance
      expect { Exports.queue(export) }.to raise_error("queue away")
    end

    it "fails an export whose job failed every retry, and keeps the job as failed" do
      export = request!
      allow(FleetList).to receive(:new).and_raise("boom")
      job = ExportJob.new(export.id).tap { |new| new.job_id = export.reload.job_id }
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
    expect(entry.changeset).to eq("export" => "Hosts", "format" => "csv", "filters" => [ "Agent: Stale" ])
  end
end
