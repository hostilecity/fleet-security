module Sbom
  # SPDX 2.3 JSON. The document describes the host, which contains its operating system and the
  # packages. The relationships come after the packages, so they are made from the packages' count alone.
  class Spdx
    MEDIA_TYPE = "application/spdx+json".freeze
    HOST = "SPDXRef-Host".freeze
    OS = "SPDXRef-OperatingSystem".freeze

    def initialize(sbom)
      @sbom = sbom
    end

    def each
      yield Sbom.open_list(head, "packages")
      Sbom.list(packages) { |text| yield text }
      yield '],"relationships":['
      Sbom.list(relationships) { |text| yield text }
      yield "]}\n"
    end

    private

    def head
      created = @sbom.reported_at.utc.iso8601
      { "spdxVersion" => "SPDX-2.3", "dataLicense" => "CC0-1.0", "SPDXID" => "SPDXRef-DOCUMENT", "name" => @sbom.hostname, "documentNamespace" => "urn:uuid:#{SecureRandom.uuid}",
        "creationInfo" => { "created" => created, "creators" => [ "Tool: #{TOOL}" ], "comment" => "The time is that of the host's package report." },
        "annotations" => Sbom.facts(@sbom).map { |fact| { "annotationDate" => created, "annotationType" => "OTHER", "annotator" => "Tool: #{TOOL}", "comment" => fact.join("=") } } }
    end

    def packages
      Enumerator.new do |list|
        list << host << operating_system
        @sbom.packages.with_index(1) { |package, number| list << package(package, number) }
      end
    end

    def relationships
      Enumerator.new do |list|
        list << relationship("SPDXRef-DOCUMENT", "DESCRIBES", HOST) << relationship(HOST, "CONTAINS", OS)
        1.upto(@sbom.packages.size) { |number| list << relationship(HOST, "CONTAINS", id(number)) }
      end
    end

    def host = unknown("SPDXID" => HOST, "name" => @sbom.hostname, "primaryPackagePurpose" => "DEVICE")
    def operating_system = unknown({ "SPDXID" => OS, "name" => @sbom.os_id, "versionInfo" => @sbom.os_version, "primaryPackagePurpose" => "OPERATING_SYSTEM" }.compact)

    def package(package, number)
      base = unknown("SPDXID" => id(number), "name" => package.name, "versionInfo" => package.version, "sourceInfo" => "Built from the source package #{package.source}.",
                     "externalRefs" => [ { "referenceCategory" => "PACKAGE-MANAGER", "referenceType" => "purl", "referenceLocator" => package.purl } ])
      return base unless package.vendor

      base.merge("supplier" => "Organization: #{package.vendor.name}", "comment" => "#{PREFIX}vendor-repository=#{HostSbom.repository_url(package.vendor)}")
    end

    # What the report does not say of a package.
    def unknown(package) = package.merge("supplier" => "NOASSERTION", "downloadLocation" => "NOASSERTION", "filesAnalyzed" => false)

    def id(number) = "SPDXRef-Package-#{number}"
    def relationship(from, type, to) = { "spdxElementId" => from, "relationshipType" => type, "relatedSpdxElement" => to }
  end
end
