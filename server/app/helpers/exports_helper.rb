# The Exports page and the Export button (EXPORT-CSV #556, FR-6.7).
module ExportsHelper
  # The first delay before the list asks for itself again; it doubles each time, up to the last.
  FIRST_REFRESH_SECONDS = 2
  LAST_REFRESH_SECONDS = 30
  FAILURES = {
    "too_large" => "Too large: a file can have #{Exports::MAX_BYTES / 1.megabyte} MB, compressed. Export it in parts, such as one tag at a time.",
    "no_room" => "There was no room left for it: the server's space for exports is full. Try again later.",
    "unknown" => "A filter cannot be applied now, because what it looks at is not known. Nothing was exported.",
    "stopped" => "It stopped before it was done. Export again.", "error" => "It could not be made. Export again."
  }.freeze
  REFUSED = {
    busy: "#{Exports::MAX_UNFINISHED} exports are still being made. Wait for one of them to finish.",
    full: "The server's space for exports is full. Each file is deleted after 24 hours: try again later.",
    unknown: "Nothing was exported: a filter cannot be applied now, because what it looks at is not known."
  }.freeze
  # What is not known of what was asked for: { code => [one, many] }, after the names of the hosts.
  GAPS = {
    "not_evaluated" => [ "is not evaluated, so what is open on it now is not known", "are not evaluated, so what is open on them now is not known" ],
    "silent" => [ "is silent for over a day, so the file has it as last known", "are silent for over a day, so the file has them as last known" ],
    "not_known" => [ "is not in it: whether it is affected is not known", "are not in it: whether they are affected is not known" ],
    "left_out" => [ "is not in it: it is not evaluated, so whether it matches is not known", "are not in it: they are not evaluated, so whether they match is not known" ],
    "undecided" => [ "finding is not in it: whether it matches is not known", "findings are not in it: whether they match is not known" ]
  }.freeze

  def export_refused(reason) = REFUSED.fetch(reason)

  def export_refresh_seconds(tick) = [ FIRST_REFRESH_SECONDS * (2**tick), LAST_REFRESH_SECONDS ].min

  # One sentence for each gap: "Old CRM and 2 more hosts are not evaluated, …".
  def export_gaps(export)
    GAPS.filter_map do |code, (one, many)|
      count, names = export.gaps[code]&.values_at("count", "names")
      "#{export_gap_subject(count, names)} #{count == 1 ? one : many}." if count
    end
  end

  private

  def export_gap_subject(count, names)
    return number_with_delimiter(count) unless names

    more = count - names.size
    [ *names, (pluralize(number_with_delimiter(more), "more host") if more.positive?) ].compact.to_sentence
  end
end
