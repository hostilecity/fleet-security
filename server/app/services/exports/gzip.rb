module Exports
  # One gzip file (RFC 1952) made in slices by jobs that share no memory. Each slice of text is compressed by itself and ends on a
  # byte without ending the stream, so the slices joined are one stream. Several gzip members in a row would be simpler, but
  # browsers stop after the first.
  module Gzip
    # checksum and size: of the whole text.
    Ending = Data.define(:checksum, :size) do
      # An empty last block, then the two, as the format has them.
      def to_s = [ 3, 0, checksum, size % (2**32) ].pack("CCVV")
    end
    HEADER = [ 0x1f, 0x8b, 8, 0, 0, 0, 3 ].pack("CCCCVCC").freeze
    INFLATE = Zlib::MAX_WBITS + 16

    module_function

    def slice(text, first:, last: nil)
      deflate = Zlib::Deflate.new(Zlib::DEFAULT_COMPRESSION, -Zlib::MAX_WBITS)
      data = deflate.deflate(text, Zlib::FULL_FLUSH)
      "#{HEADER if first}#{data}#{last}".b
    ensure
      deflate&.reset
      deflate&.close
    end
  end
end
