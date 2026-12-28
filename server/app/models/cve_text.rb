# The CVE ids in text that was typed or pasted, and what in it is none (CVE-SEARCH #554), each once in its order. Every id is
# found, in either case, with any kind of dash, as a distribution's own record of it ("DEBIAN-CVE-2026-1234"), whatever joins it
# to the next one (a slash, a bar) and inside a web address. What else its word says is named too, but for the rest of the address.
#
# The time it takes grows with the text and no faster, whatever is in it: words are taken apart by the characters between
# them, and no expression looks around itself or tries a run of characters from each of its places.
class CveText
  # More than any list of FleetCves::MAX ids needs; a caller refuses a longer text and says so.
  MAX = 100.kilobytes

  SPACE = /[\s,;]+/
  JOINS = %r{[/|:]+}
  BETWEEN = /([^\p{L}\p{N}-]+)/ # kept by split
  LETTER = /[\p{L}\p{N}]/
  HOST = /\A[\p{L}\p{N}.-]+\z/ # and a dot between two names
  YEAR = /\A\d{4}\z/
  NUMBER = /\A\d{4,19}\z/ # with YEAR, AdvisoryCves::PATTERN
  PREFIXES = %w[DEBIAN UBUNTU].freeze
  FOUND = "\n".freeze # stands where an id was; no word has one

  attr_reader :ids, :others

  def initialize(text)
    @ids = Set.new
    @others = Set.new
    text.scrub(" ").gsub(/\p{Pd}/, "-").split(SPACE).each { |word| read(word) }
    @ids = @ids.to_a
    @others = @others.to_a
  end

  private

  def read(word)
    rest = without_ids(word)
    if !rest.include?(FOUND) then name(word)
    elsif !address?(word) then rest.split(FOUND).flat_map { |part| part.split(JOINS) }.each { |part| name(part) }
    end
  end

  # The word with FOUND for each id, which it keeps.
  def without_ids(word) = word.split(BETWEEN).map { |run| run.match?(/CVE-\d/i) ? run_without_ids(run) : run }.join

  # A run of letters, digits and dashes: an id is three of its parts, and no number follows.
  def run_without_ids(run)
    parts = run.split("-", -1)
    kept = []
    until parts.empty?
      if id?(parts)
        @ids << parts.shift(3).join("-").upcase
        kept.pop if PREFIXES.include?(kept.last&.upcase)
        kept << FOUND
      else
        kept << parts.shift
      end
    end
    kept.join("-")
  end

  def id?(parts) = parts[0].casecmp?("CVE") && parts[1]&.match?(YEAR) && parts[2]&.match?(NUMBER) && !parts[3]&.match?(/\A\d/)

  def address?(word)
    host, slash, = word.partition("/")
    word.include?("://") || (!slash.empty? && host.match?(HOST) && host.split(".", -1).then { |names| names.many? && names.none?(&:empty?) })
  end

  # Without what is around it that is no letter or digit.
  def name(word)
    first = word.index(LETTER) or return

    @others << word[first..word.rindex(LETTER)]
  end
end
