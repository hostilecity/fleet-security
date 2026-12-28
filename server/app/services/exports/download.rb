module Exports
  # An export's file as a response body: one slice in memory at a time, whatever the file's size.
  class Download
    def initialize(export, gzip: true)
      @export = export
      @gzip = gzip
    end

    # The length is said, so a download that ends early fails in the browser instead of passing for the whole file.
    def headers
      {
        "Content-Type" => Export::MEDIA_TYPES.fetch(@export.file_format), "Content-Disposition" => ActionDispatch::Http::ContentDisposition.format(disposition: "attachment", filename: @export.file_name),
        "Content-Length" => (@gzip ? @export.byte_size : @export.text_size).to_s, "Content-Encoding" => ("gzip" if @gzip), "Vary" => "Accept-Encoding", "Cache-Control" => "no-store"
      }.compact
    end

    def each(&)
      return slices(&) if @gzip

      inflate = Zlib::Inflate.new(Gzip::INFLATE)
      slices { |data| inflate.inflate(data, &) }
    ensure
      inflate&.close
    end

    private

    # A slice that is gone (the export's day ended meanwhile) raises, which breaks the connection off.
    def slices
      @export.chunk_count.times { |number| yield ExportChunk.uncached { ExportChunk.find([ @export.id, number ]) }.data }
    end
  end
end
