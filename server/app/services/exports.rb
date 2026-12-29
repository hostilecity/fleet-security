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
  MAX_BYTES = 512.megabytes
  # An export whose job is lost is taken up again this long after it last moved, RESUMES times while it does not move.
  LOST_AFTER = 1.minute
  RESUMES = 3

  # A request that is refused: busy (the operator has MAX_UNFINISHED at work), full (the server's storage limit), or unknown (a filter
  # cannot be applied, since what it looks at is not known).
  class Refused < StandardError
    attr_reader :reason

    def initialize(reason)
      @reason = reason
      super(reason.to_s)
    end
  end

  module_function

  # The most all exports together may take, compressed (FLEET_EXPORT_STORAGE_MB).
  def storage = Rails.configuration.x.exports.storage

  # filters: the page's, as text. Raises ActiveRecord::RecordNotFound when what they name is gone, and Refused.
  def request!(kind:, file_format:, filters:, operator:)
    source = KINDS.fetch(kind).new(filters)
    raise Refused, :unknown if source.unknown?

    export = Export.transaction do
      operator.lock!
      mine = Export.where(operator:)
      raise Refused, :busy if mine.unfinished.count >= MAX_UNFINISHED

      mine.where(id: mine.ended.order(id: :desc).offset(KEPT - 1).select(:id)).delete_all
      raise Refused, :full if Export.sum(:byte_size) >= storage

      mine.create!(kind:, file_format:, filters: source.filters, title: source.title, conditions: source.conditions, file_stem: source.file_stem).tap do |made|
        Audit.record(actor: operator, action: Audit::Actions::EXPORT_REQUESTED, target: made, changes: { "export" => source.title, "format" => file_format, "filters" => source.conditions })
      end
    end
    queue(export)
    export
  end

  # Queues the job that writes the export, or goes on with it. Its id is stored first, so an export whose job never got to the
  # queue is found (resume_lost!).
  def queue(export)
    job = ExportJob.new(export.id)
    return if Export.unfinished.where(id: export.id).update_all(job_id: job.job_id, updated_at: Time.current).zero?

    job.enqueue || raise(job.enqueue_error)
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
    Export.transaction do
      export = Export.lock.find_by(id: export.id)
      next false unless export&.unfinished?

      export.chunks.delete_all
      export.update!(state: "failed", failure:, chunk_count: 0, byte_size: 0, finished_at: now, expires_at: now + Export::KEPT_FOR)
    end
  end

  # Runs every 2 minutes (ExportPruneJob).
  def prune!(now: Time.current)
    resume_lost!(now:)
    Export.where(expires_at: ..now).delete_all
  end

  # A worker that is killed (for its memory, or by a deploy that would not wait) leaves its job failed or gone, and nobody to tell the
  # export. An export whose job still waits, or runs, is left alone however long that takes.
  def resume_lost!(now: Time.current)
    still = Export.unfinished.where(updated_at: ..(now - LOST_AFTER)).to_a
    jobs = SolidQueue::Job.where(active_job_id: still.filter_map(&:job_id), finished_at: nil).includes(:failed_execution).index_by(&:active_job_id)
    still.each do |export|
      job = jobs[export.job_id]
      next if job && !job.failed_execution

      job&.failed_execution&.discard # it is not a failure to look at: the export goes on, or says that it stopped
      next fail!(export, "stopped", now:) if export.resumes >= RESUMES

      # Counted once, however many sweeps see it, and not if it moved meanwhile.
      queue(export) if Export.unfinished.where(id: export.id, updated_at: export.updated_at).update_all(resumes: export.resumes + 1).positive?
    end
  end
end
