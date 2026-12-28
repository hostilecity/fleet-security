module Exports
  # Writes an export's file a batch at a time (ADR 0047). A batch is read in one snapshot, so what its rows say of a host belongs
  # together, and committed with the place the next one starts, so a job that stops anywhere is taken on from there. Two at once
  # cannot both write: a batch counts only while the export is where it was read from.
  class Writer
    # A file is refused early once this many rows say how large it would be, by this much more than the limit.
    JUDGED_FROM = 10_000
    MARGIN = 1.25

    def initialize(export)
      @export = export
      @ended = !export.unfinished?
      @export.update!(state: "running", started_at: Time.current) if @export.state == "queued"
    end

    def ended? = @ended

    def write_batch
      batch, gaps, expected = read
      return stop("unknown") unless batch

      first = @export.chunk_count.zero?
      format = Format.for(@export.file_format).new(@export.source.columns)
      text = "#{format.header if first}#{format.rows(batch.rows)}"
      checksum = Zlib.crc32(text, @export.checksum)
      size = @export.text_size + text.bytesize
      data = Gzip.slice(text, first:, last: (Gzip::Ending.new(checksum:, size:) if batch.after.nil?))
      rows, hosts, bytes = @export.row_count + batch.rows.size - batch.host_rows, @export.host_row_count + batch.host_rows, @export.byte_size + data.bytesize
      return stop("too_large") if bytes > MAX_BYTES || too_large_ahead?(bytes, rows, expected)
      return stop("no_room") if Export.where.not(id: @export.id).sum(:byte_size) + bytes > Exports.storage

      commit(data, gaps:, checksum:, text_size: size, byte_size: bytes, row_count: rows, host_row_count: hosts, position: batch.after, expected_rows: expected)
    end

    private

    # [the batch, or nil when a filter can no longer be applied; the gaps, on the last one; the rows the file will have, or nil]
    def read
      snapshot do
        source = @export.source # anew for each batch: it keeps what it has read
        next if source.unknown?

        batch = source.batch(@export.position)
        [ batch, (batch.after.nil? ? source.gaps : {}), @export.expected_rows || source.expected_rows(batch) ]
      end
    end

    # Specs have a transaction open already.
    def snapshot(&) = Export.connection.transaction_open? ? yield : Export.transaction(isolation: :repeatable_read, &)

    def too_large_ahead?(bytes, rows, expected) = expected && rows >= JUDGED_FROM && bytes.fdiv(rows) * expected > MAX_BYTES * MARGIN

    def stop(failure)
      Exports.fail!(@export, failure)
      @ended = true
    end

    def commit(data, position:, **figures)
      number = @export.chunk_count
      ending = position.nil? ? { state: "done", finished_at: Time.current, expires_at: Export::KEPT_FOR.from_now } : {}
      values = { position:, chunk_count: number + 1, resumes: 0, updated_at: Time.current, **figures, **ending }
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
