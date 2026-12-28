# Helpers for the exports' specs (EXPORT-CSV #556).
module ExportHelpers
  # Asks for an export, writes it to its end and returns it.
  def export!(kind, filters = {}, file_format: "jsonl", operator: create(:operator))
    export = Exports.request!(kind:, file_format:, filters:, operator:)
    Exports.write(export, seconds: 60)
    export.reload
  end

  # The file's text, as a client that takes gzip has it, checked against the one a client that does not gets.
  def export_text(export)
    file = +"".b
    Exports::Download.new(export).each { |data| file << data }
    expect(file.bytesize).to eq(export.byte_size)
    text = Zlib::GzipReader.new(StringIO.new(file)).read # raises on a wrong length or checksum, and reads one gzip member
    plain = +"".b
    Exports::Download.new(export, gzip: false).each { |data| plain << data }
    expect(plain).to eq(text.b)
    expect(text.bytesize).to eq(export.text_size)
    text.force_encoding(Encoding::UTF_8)
  end

  # Strict RFC 4180, as an independent reader of it (Ruby 3.4 has no csv library of its own): lists of cells.
  def parse_csv(text)
    scanner = StringScanner.new(text)
    rows = [ [] ]
    until scanner.eos?
      cell = scanner.scan(/"(?:[^"]|"")*"/) || scanner.scan(/[^",\r\n]*/)
      rows.last << (cell.start_with?('"') ? cell[1..-2].gsub('""', '"') : cell)
      next if scanner.skip(/,/)

      scanner.skip(/\r\n/) or raise "no end of line at #{scanner.rest.first(40).inspect}"
      rows << [] unless scanner.eos?
    end
    rows
  end

  def csv_hashes(text) = parse_csv(text).then { |header, *rows| rows.map { |row| header.zip(row).to_h } }

  # The file's rows, from JSON Lines.
  def export_rows(export) = export_text(export).each_line.map { |line| JSON.parse(line) }
end

RSpec.configure { |config| config.include ExportHelpers }
