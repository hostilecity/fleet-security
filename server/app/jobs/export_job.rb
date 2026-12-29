# Writes an export (EXPORT-CSV #556, ADR 0047) for SLICE_SECONDS at a time and queues itself for the rest, behind every other
# waiting job, so a long export never keeps a host's matching or an import waiting for more than a slice.
class ExportJob < ApplicationJob
  queue_as :default
  PRIORITY = 20
  queue_with_priority PRIORITY
  SLICE_SECONDS = 15

  # After its last attempt the job is kept as failed, as every other, and the operator is told.
  after_discard do |job, _error|
    export = Export.find_by(id: job.arguments.first)
    Exports.fail!(export, "error") if export&.job_id == job.job_id
  end

  def perform(export_id)
    export = Export.find_by(id: export_id) or return # expired or replaced meanwhile

    return if export.job_id != job_id # lost and taken up again by another job (Exports.resume_lost!)

    Exports.queue(export) if Exports.write(export, seconds: SLICE_SECONDS)
  end
end
