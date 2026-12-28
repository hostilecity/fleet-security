module Exports
  # Writes an export's file a batch at a time (ADR 0047). Each batch is committed with the place the next one starts, so a job that
  # stops anywhere is taken on from there, and two at once cannot both write: a batch counts only while the export is where it
  # was read from.
  class Writer
    def initialize(export)
      @export = export
      @ended = !export.unfinished?
      start unless @ended
    end

    def ended? = @ended

    def write_batch
      batch = @source.batch(@export.position)
      text = @format.rows(batch.rows)
      text = @format.header + text if @export.chunk_count.zero?
      checksum = Zlib.crc32(text, @export.checksum)
      size = @export.text_size + text.bytesize
      data = Gzip.slice(text, first: @export.chunk_count.zero?, last: (Gzip::Ending.new(checksum:, size:) if batch.after.nil?))
      return @ended = Exports.fail!(@export, "too_large") || true if @export.byte_size + data.bytesize > MAX_BYTES

      commit(data, checksum:, text_size: size, row_count: @export.row_count + batch.rows.size, position: batch.after)
    end

    private

    def start
      @export.update!(state: "running", started_at: Time.current) if @export.state == "queued"
      @source = @export.source
      @format = Format.for(@export.file_format).new(@source.columns)
    end

    def commit(data, position:, **figures)
      number = @export.chunk_count
      ending = position.nil? ? { state: "done", gaps: @source.gaps, finished_at: Time.current, expires_at: Export::KEPT_FOR.from_now } : {}
      values = { position:, byte_size: @export.byte_size + data.bytesize, chunk_count: number + 1, updated_at: Time.current, **figures, **ending }
      written = Export.transaction do
        # Another job's batch, or prune!, came first: this one's is dropped.
        next false if Export.unfinished.where(id: @export.id, chunk_count: number).update_all(values).zero?

        ExportChunk.insert!({ export_id: @export.id, number:, data: }, returning: false)
        true
      end
      written ? @export.assign_attributes(values) : @ended = true
      @ended ||= position.nil?
    end
  end
end
