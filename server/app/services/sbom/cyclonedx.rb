module Sbom
  # CycloneDX 1.6 JSON (ECMA-424). The host is the BOM's subject, and its components are its operating system, by which
  # scanners tell the distribution, then the packages.
  class Cyclonedx
    MEDIA_TYPE = "application/vnd.cyclonedx+json; version=1.6".freeze

    def initialize(sbom)
      @sbom = sbom
    end

    def each
      yield Sbom.open_list(head, "components")
      Sbom.list(components) { |text| yield text }
      yield "]}\n"
    end

    private

    def head
      { "$schema" => "http://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat" => "CycloneDX", "specVersion" => "1.6", "serialNumber" => "urn:uuid:#{SecureRandom.uuid}", "version" => 1,
        "metadata" => {
          "timestamp" => @sbom.reported_at.utc.iso8601, "tools" => { "components" => [ { "type" => "application", "name" => TOOL } ] },
          "component" => { "type" => "device", "bom-ref" => "host", "name" => @sbom.hostname },
          "properties" => Sbom.facts(@sbom).map { |name, value| { "name" => name, "value" => value } }
        },
        # Never "complete": software installed without dpkg is not seen.
        "compositions" => [ { "aggregate" => @sbom.incomplete? ? "incomplete" : "unknown", "assemblies" => [ "host" ] } ] }
    end

    def components
      Enumerator.new do |list|
        list << operating_system
        @sbom.packages { |package| list << component(package) }
      end
    end

    def operating_system = { "type" => "operating-system", "bom-ref" => "os", "name" => @sbom.os_id, "version" => @sbom.os_version }.compact

    def component(package)
      base = { "type" => "library", "bom-ref" => package.purl, "name" => package.name, "version" => package.version, "purl" => package.purl }
      return base unless package.vendor

      url = HostSbom.repository_url(package.vendor)
      base.merge("supplier" => { "name" => package.vendor.name, "url" => [ url ] }, "properties" => [ { "name" => "#{PREFIX}vendor-repository", "value" => url } ])
    end
  end
end
