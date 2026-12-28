# The published SBOM schemas (SBOM-EXPORT #570; spec/fixtures/sbom/README.md), read from the repository only.
module SbomHelpers
  DIRECTORY = Rails.root.join("spec/fixtures/sbom")

  def self.schema(path)
    @schemas ||= {}
    @schemas[path] ||= JSONSchemer.schema(DIRECTORY.join(path).read.then { |text| JSON.parse(text) }, format: true, ref_resolver: lambda { |uri|
      JSON.parse(DIRECTORY.join("cyclonedx", File.basename(uri.path)).read) # a schema the BOM's refers to; one not vendored fails
    })
  end

  SCHEMAS = { "cyclonedx" => "cyclonedx/bom-1.6.schema.json", "spdx" => "spdx/spdx-schema.json" }.freeze

  # What the format's published schema says is wrong with the document.
  def schema_errors(format, document) = SbomHelpers.schema(SCHEMAS.fetch(format)).validate(document).first(5).map { |error| error.fetch("error") }
end
