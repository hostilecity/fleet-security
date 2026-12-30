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
    "report_old" => [ "has a package report older than %{days} days, so the file has it as last known", "have package reports older than %{days} days, so the file has them as last known" ],
    "no_report" => [ "has sent no package report yet, so its packages are not known", "have sent no package report yet, so their packages are not known" ],
    "no_result" => [ "has no result yet, so its checks are in the file as not evaluated", "have no result yet, so their checks are in the file as not evaluated" ],
    "not_known" => [ "is not in it: whether it is affected is not known", "are not in it: whether they are affected is not known" ],
    "left_out" => [ "is not in it: it is not evaluated, so whether it matches is not known", "are not in it: they are not evaluated, so whether they match is not known" ],
    "not_triaged" => [ "is not in it: its findings are not triaged yet, so whether it matches is not known", "are not in it: their findings are not triaged yet, so whether they match is not known" ],
    "left_out_old" => [ "is not in it: it is silent or its package report is old, so whether it matches now is not known",
                        "are not in it: they are silent or their package reports are old, so whether they match now is not known" ],
    "reboot_unknown" => [ "is not in it: whether it needs a reboot is not known, so whether it matches is not known", "are not in it: whether they need a reboot is not known, so whether they match is not known" ],
    "deadline_not_known" => [ "is not in it: whether it has overdue findings is not known", "are not in it: whether they have overdue findings is not known" ],
    "undecided" => [ "finding is not in it: whether it matches is not known", "findings are not in it: whether they match is not known" ]
  }.freeze

  def export_refused(reason) = REFUSED.fetch(reason)

  def export_refresh_seconds(tick) = [ FIRST_REFRESH_SECONDS * (2**tick), LAST_REFRESH_SECONDS ].min

  # One sentence for each gap: "Old CRM and 2 more hosts are not evaluated, …".
  def export_gaps(export)
    GAPS.filter_map do |code, (one, many)|
      count, names, days = export.gaps[code]&.values_at("count", "names", "days")
      "#{export_gap_subject(count, names)} #{format(count == 1 ? one : many, days:)}." if count
    end
  end

  # "1,024 findings", of what the file is about; the rows of hosts after them are export_host_rows.
  def export_count(export) = pluralize(number_with_delimiter(export.row_count), Exports::KINDS.fetch(export.kind).subject)

  def export_host_rows(export) = ("and #{pluralize(number_with_delimiter(export.host_row_count), 'host')} not fully known" if export.host_row_count.positive?)

  # What a download's audit entry says is in the file.
  def export_audit(export) = { "export" => export.title, "records" => export.row_count, "hosts_not_fully_known" => export.host_row_count.nonzero? }.compact

  private

  def export_gap_subject(count, names)
    return number_with_delimiter(count) unless names

    more = count - names.size
    [ *names, (pluralize(number_with_delimiter(more), "more host") if more.positive?) ].compact.to_sentence
  end
end
