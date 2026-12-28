# The Exports page and the Export button (EXPORT-CSV #556, FR-6.7).
module ExportsHelper
  # The first delay before the list asks for itself again; it doubles each time, up to the last.
  FIRST_REFRESH_SECONDS = 2
  LAST_REFRESH_SECONDS = 30
  FAILURES = {
    "too_large" => "Too large. Narrow it with filters and export again.", "stopped" => "It stopped before it was done. Export again.",
    "error" => "It could not be made. Export again."
  }.freeze

  def export_refresh_seconds(tick) = [ FIRST_REFRESH_SECONDS * (2**tick), LAST_REFRESH_SECONDS ].min

  # "Status: stale, Tag: web".
  def export_conditions(export) = export.conditions.map { |name, value| "#{name.humanize}: #{value.tr('_', ' ')}" }.join(", ").presence

  # What the file leaves out because it is not known.
  def export_gaps(export)
    { "not_evaluated" => [ "is not evaluated, so what is open on it now is not known", "are not evaluated, so what is open on them now is not known" ],
      "not_known" => [ "is not in it: whether it is affected is not known", "are not in it: whether they are affected is not known" ] }.filter_map do |code, (one, many)|
      hosts = export.gaps[code].to_i
      "#{number_with_delimiter(hosts)} #{hosts == 1 ? "host #{one}" : "hosts #{many}"}." if hosts.positive?
    end
  end
end
