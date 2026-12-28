# A host's SBOM as a standard document (SBOM-EXPORT #570, FR-6.7), from a HostSbom. Each format is a response body: each
# yields the JSON in pieces of BATCH packages, so the largest report is never held as one text. Nothing is read from the
# database here, so a document that has begun is finished.
#
# - The document's time is the package report's, never the request's, and every request makes a document of its own (its
#   serial number or namespace). Both standards mean the document's own time by that field, so the document says that it is
#   not (timestamp-is), and when it was made (generated-at).
# - Both formats say the same. What they have no field for (facts) is a CycloneDX property, and an SPDX annotation
#   "name=value".
# - No supplier, licence or dependency is claimed that the report does not give.
module Sbom
  FORMATS = { "cyclonedx" => "Sbom::Cyclonedx", "spdx" => "Sbom::Spdx" }.freeze
  TOOL = "Fleet Security".freeze
  PREFIX = "fleet-security:".freeze
  BATCH = 250

  module_function

  def document(format, sbom) = FORMATS.fetch(format).constantize.new(sbom)

  # [name, value] of what the document says about its evidence.
  def facts(sbom)
    [
      [ "timestamp-is", "package-report" ], [ "generated-at", Time.current.utc.iso8601 ],
      [ "host-id", sbom.host_id ], [ "enrollment-state", sbom.enrollment_state ],
      [ "package-report-id", sbom.report_id ], [ "package-report-received-at", sbom.received_at.utc.iso8601 ],
      [ "skipped-packages", sbom.skipped_count ], [ "vendor-packages-known", sbom.vendors_known? ],
      *sbom.caveats.map { |code| [ "caveat", code ] }
    ].map { |name, value| [ PREFIX + name, value.to_s ] }
  end

  # The JSON object of head with one more member, a list named name, left open for its items.
  def open_list(head, name) = "#{JSON.generate(head).delete_suffix('}')},#{JSON.generate(name)}:["

  # Yields the items' JSON in batches, each after the first with a comma before it.
  def list(items)
    items.each_slice(BATCH).with_index { |slice, i| yield "#{',' unless i.zero?}#{slice.map { |item| JSON.generate(item) }.join(',')}" }
  end
end
