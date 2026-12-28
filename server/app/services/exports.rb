# Exports of the dashboard's data as CSV or JSON Lines (EXPORT-CSV #556, FR-6.7, ADR 0047): request! records one and queues it, write
# takes it on for a while, prune! deletes the old ones. The sources (Exports::Source) read what the page they are asked from
# reads, through the same query objects, so a file holds what the page's filters keep.
module Exports
  # What can be exported. A page sends its kind and its filters (app/views/exports/_button.html.erb).
  KINDS = {
    "hosts" => Hosts, "findings" => Findings, "host_findings" => HostFindings, "cve_hosts" => CveHosts,
    "cis_results" => CisResults, "exceptions" => CisExceptions, "audit_log" => AuditLog
  }.freeze

  MAX_UNFINISHED = 3 # an operator
  # The newest that ended, an operator; an older one makes room.
  KEPT = 10
  # Compressed. A file that would be larger is not made: it is never cut short.
  MAX_BYTES = 256.megabytes
  # An export that has not moved for this long failed: its job was lost, or never had a turn.
  STALLED_AFTER = 1.hour

  # The operator has MAX_UNFINISHED exports at work.
  class Busy < StandardError; end

  module_function

  # filters: the page's, as text. Raises ActiveRecord::RecordNotFound when what they name is gone.
  def request!(kind:, file_format:, filters:, operator:)
    source = KINDS.fetch(kind).new(filters)
    export = Export.transaction do
      operator.lock!
      mine = Export.where(operator:)
      raise Busy if mine.unfinished.count >= MAX_UNFINISHED

      mine.where(id: mine.ended.order(id: :desc).offset(KEPT - 1).select(:id)).delete_all
      mine.create!(kind:, file_format:, filters: source.filters, title: source.title, conditions: source.conditions, file_stem: source.file_stem).tap do |made|
        Audit.record(actor: operator, action: Audit::Actions::EXPORT_REQUESTED, target: made, changes: { "export" => source.title, "format" => file_format, "filters" => source.conditions })
      end
    end
    ExportJob.perform_later(export.id)
    export
  end

  # Writes batches, at least one, until the file is done or the time is up. Whether there is more to write.
  def write(export, seconds:)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
    writer = Writer.new(export)
    until writer.ended?
      writer.write_batch
      return !writer.ended? if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
    end
    false
  end

  # Ends an unfinished export without a file. Whether it was unfinished.
  def fail!(export, failure, now: Time.current)
    export.with_lock do
      next false unless export.unfinished?

      export.chunks.delete_all
      export.update!(state: "failed", failure:, chunk_count: 0, byte_size: 0, finished_at: now, expires_at: now + Export::KEPT_FOR)
    end
  rescue ActiveRecord::RecordNotFound
    false
  end

  def prune!(now: Time.current)
    Export.unfinished.where(updated_at: ..(now - STALLED_AFTER)).find_each { |export| fail!(export, "stopped", now:) }
    Export.where(expires_at: ..now).delete_all
  end
end
