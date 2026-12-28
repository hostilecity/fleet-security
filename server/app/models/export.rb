# A file of the dashboard's data an operator asked for (EXPORT-CSV #556, FR-6.7, ADR 0047): what is in it (kind, filters and title), how far
# it is, and, once done, its size. Exports.request! makes it, ExportJob writes it a batch at a time, and only the operator who
# asked can see or download it. Deleted KEPT_FOR after it ended.
#
# The file is one gzip stream, in slices (ExportChunk). text_size and checksum are of the text it holds, position is where the
# next batch starts, and gaps is what is not known of what was asked for ({ code => { count, names } }, Exports::Source#gaps).
class Export < ApplicationRecord
  FORMATS = { "csv" => "CSV", "jsonl" => "JSON Lines" }.freeze
  MEDIA_TYPES = { "csv" => "text/csv; charset=utf-8; header=present", "jsonl" => "application/x-ndjson; charset=utf-8" }.freeze
  FAILURES = %w[too_large no_room unknown stopped error].freeze
  KEPT_FOR = 24.hours

  belongs_to :operator
  has_many :chunks, class_name: "ExportChunk", dependent: :delete_all # the foreign key deletes an export's own

  validates :kind, inclusion: { in: ->(_) { Exports::KINDS.keys } }
  validates :file_format, inclusion: { in: FORMATS.keys }

  scope :unfinished, -> { where(state: %w[queued running]) }
  scope :ended, -> { where(state: %w[done failed]) }
  scope :kept, ->(now = Time.current) { where("expires_at IS NULL OR expires_at > ?", now) }

  def unfinished? = state.in?(%w[queued running])
  def done? = state == "done"
  def failed? = state == "failed"

  # What it reads, with nothing read yet.
  def source = Exports::KINDS.fetch(kind).new(filters)

  # When its reading began: nothing in it is older than its own times say, and nothing after it need be in it. "incomplete" when
  # something that belongs in it is not, because it is not known (gaps).
  def file_name = "#{file_stem}-#{'incomplete-' if incomplete?}#{(started_at || created_at).utc.strftime('%Y-%m-%d-%H%MZ')}.#{file_format}"

  # Silent hosts are in the file, as last known.
  def incomplete? = gaps.except("silent").any?

  # Whether every slice is there: a restored backup has the row without its file.
  def file? = done? && chunks.count == chunk_count
end
