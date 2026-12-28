require "json"

module Exports
  # A row of values as a line of the file. Text comes from agents, advisories and operators, so it is hostile.
  module Format
    def self.for(name) = { "csv" => Csv, "jsonl" => JsonLines }.fetch(name)

    def self.time(value) = value.utc.iso8601

    # RFC 4180, UTF-8, text always quoted, lines ended by CR LF. An unknown value is an empty cell.
    #
    # A spreadsheet runs a cell that starts with one of = + - @ as a formula, spaces and control characters before it included, and takes
    # their full-width and small forms for them. Such text gets an apostrophe in front, which makes it text (OWASP, "CSV Injection"). One
    # that splits lines at semicolons or tabs, as Excel does in many countries, starts cells inside ours, so the same goes
    # for what follows one of those or a line break. Numbers are the server's own and stay numbers.
    class Csv
      CELL = /(?:[;\t\r\n]|\A)[[:space:][:cntrl:]\p{Cf}"']*+/
      FORMULA = /\A[=+\-@＝＋－＠﹢﹣﹦﹫]/

      def self.safe(text)
        text.gsub(CELL) { |start| Regexp.last_match.post_match.match?(FORMULA) ? "#{start}'" : start }
      end

      def initialize(columns) = @columns = columns

      def header = "#{@columns.join(',')}\r\n"

      def rows(rows) = rows.map { |row| "#{row.map { |value| cell(value) }.join(',')}\r\n" }.join

      private

      def cell(value)
        case value
        when nil then ""
        when Integer, Float, true, false then value.to_s
        when String then quoted(value)
        when Time then Format.time(value)
        when Date then value.iso8601
        when Array then quoted(value.join("; "))
        when Hash then quoted(value.to_json)
        else raise ArgumentError, "no cell for #{value.class}"
        end
      end

      def quoted(text) = "\"#{Csv.safe(text).gsub('"', '""')}\""
    end

    # A JSON object a line, every value as it is.
    class JsonLines
      def initialize(columns) = @columns = columns

      def header = ""

      def rows(rows) = rows.map { |row| "#{JSON.generate(@columns.zip(row.map { |value| plain(value) }).to_h)}\n" }.join

      private

      def plain(value)
        case value
        when Time then Format.time(value)
        when Date then value.iso8601
        else value
        end
      end
    end
  end
end
