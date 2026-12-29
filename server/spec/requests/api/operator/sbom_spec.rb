require "rails_helper"

# A host's SBOM through the operator API (SBOM-EXPORT #570, FR-6.7), validated against the published schemas.
RSpec.describe "Operator API SBOM", type: :request do
  include OperatorReads
  include SbomHelpers

  let!(:exporter) { ServiceCredentials.create!(name: "SBOM archive", scopes: %w[sbom:read], expiry: "90d", actor: Audit::SYSTEM) }
  let(:credential) { exporter.plaintext }
  let(:ubuntu) { { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" } }
  let(:packages) { [ [ "libstdc++6", "14.2.0-19", "gcc-14" ], [ "zlib1g", "1:1.3.dfsg+really1.3.1-1+b1", "zlib", "i386" ], [ "bash", "5.2.37-2", nil ] ] }
  let(:host) { debian_host(hostname: "vm-01.example.lan", packages:) }
  let(:path) { "/hosts/#{host.id}/sbom" }

  # The document in one format, valid by its published schema.
  def sbom!(format, path = self.path, **params)
    read(path, format == "cyclonedx" ? params : { format:, **params })
    expect(response).to have_http_status(:ok), response.body
    document.tap { |document| expect(schema_errors(format, document)).to eq([]) }
  end

  def document = JSON.parse(response.body) # not #json, which parses application/json only

  def purls(document)
    return document["components"].filter_map { |component| component["purl"] } if document["bomFormat"]

    document["packages"].flat_map { |package| Array(package["externalRefs"]).map { |ref| ref["referenceLocator"] } }
  end

  # The document's own statements about its evidence, [name, value], from either format.
  def facts(document)
    pairs = document["bomFormat"] ? document["metadata"]["properties"].map { |property| property.values_at("name", "value") } : document["annotations"].map { |note| note["comment"].split("=", 2) }
    pairs.map { |name, value| [ name.delete_prefix("fleet-security:"), value ] }
  end

  def unavailable!(reason, path = self.path)
    Sbom::FORMATS.each_key do |format|
      read(path, { format: })
      expect_refusal(:conflict, "sbom_unavailable")
      expect(json["error"]).to include("reason" => reason, "message" => a_string_including(HostSbom::REASONS.fetch(reason)))
    end
  end

  # A config report naming packages the agent found in a vendor's repository.
  def vendor_packages!(host, *lines, at: Time.current)
    host_config!(host, at:).tap { |config| config.update!(facts: config.facts.merge("apt.vendor_packages" => { "state" => "ok", "value" => lines })) }
  end

  it "gives CycloneDX 1.6 by default: the host, its distribution, and every package with its package URL" do
    document = sbom!("cyclonedx")
    expect(response.headers).to include("Content-Type" => "application/vnd.cyclonedx+json; version=1.6", "Cache-Control" => "no-store")
    expect(document).to include("bomFormat" => "CycloneDX", "specVersion" => "1.6", "version" => 1, "serialNumber" => match(/\Aurn:uuid:\h{8}-/))
    expect(document["metadata"]["component"]).to eq("type" => "device", "bom-ref" => "host", "name" => "vm-01.example.lan")
    expect(document["components"].first).to eq("type" => "operating-system", "bom-ref" => "os", "name" => "debian", "version" => "13")
    expect(document["components"].drop(1).map { |component| component.values_at("name", "version") }).to eq([ [ "bash", "5.2.37-2" ], [ "libstdc++6", "14.2.0-19" ], [ "zlib1g", "1:1.3.dfsg+really1.3.1-1+b1" ] ])
    expect(purls(document)).to eq([ "pkg:deb/debian/bash@5.2.37-2?arch=amd64&distro=debian-13&upstream=bash",
                                    "pkg:deb/debian/libstdc%2B%2B6@14.2.0-19?arch=amd64&distro=debian-13&upstream=gcc-14",
                                    "pkg:deb/debian/zlib1g@1:1.3.dfsg%2Breally1.3.1-1%2Bb1?arch=i386&distro=debian-13&upstream=zlib" ])
    expect(document["compositions"]).to eq([ { "aggregate" => "unknown", "assemblies" => [ "host" ] } ])
  end

  it "gives SPDX 2.3 when asked, with the same packages and facts, each contained by the host" do
    document = sbom!("spdx")
    expect(response.headers).to include("Content-Type" => "application/spdx+json", "Cache-Control" => "no-store")
    expect(document).to include("spdxVersion" => "SPDX-2.3", "dataLicense" => "CC0-1.0", "name" => "vm-01.example.lan", "documentNamespace" => match(/\Aurn:uuid:\h{8}-/))
    expect(document["packages"].first(2).map { |package| package.values_at("name", "versionInfo", "primaryPackagePurpose") }).to eq([ [ "vm-01.example.lan", nil, "DEVICE" ], [ "debian", "13", "OPERATING_SYSTEM" ] ])
    expect(document["packages"][3]).to include("name" => "libstdc++6", "versionInfo" => "14.2.0-19", "supplier" => "NOASSERTION", "sourceInfo" => "Built from the source package gcc-14.")
    described, *contained = document["relationships"]
    expect(described).to eq("spdxElementId" => "SPDXRef-DOCUMENT", "relationshipType" => "DESCRIBES", "relatedSpdxElement" => "SPDXRef-Host")
    expect(contained.map { |relationship| relationship["relatedSpdxElement"] }).to eq(document["packages"].drop(1).map { |package| package["SPDXID"] })
    expect(contained).to all(include("spdxElementId" => "SPDXRef-Host", "relationshipType" => "CONTAINS"))
    other = sbom!("cyclonedx")
    expect(purls(document)).to eq(purls(other))
    timeless = ->(list) { list.reject { |name, _| name == "generated-at" } }
    expect(timeless.(facts(document))).to eq(timeless.(facts(other)))
    expect(facts(document)).to include([ "host-id", host.id.to_s ], [ "enrollment-state", "active" ], [ "skipped-packages", "0" ], [ "package-report-id", HostPackageSet.find_by!(host:).report_id ])
  end

  it "is checked by schemas that refuse a wrong document" do
    bom = sbom!("cyclonedx")
    expect(schema_errors("cyclonedx", bom.merge("components" => [ { "name" => "bash" } ]))).not_to be_empty
    expect(schema_errors("cyclonedx", bom.deep_merge("metadata" => { "timestamp" => "yesterday" }))).not_to be_empty
    spdx = sbom!("spdx")
    expect(schema_errors("spdx", spdx.except("creationInfo"))).not_to be_empty
    expect(schema_errors("spdx", spdx.merge("packages" => [ { "SPDXID" => "SPDXRef-Host", "name" => "bash" } ]))).not_to be_empty
  end

  it "names Ubuntu's packages as Ubuntu's, and a release outside the fleet profile as what it is" do
    noble = debian_host(hostname: "vm-02.example.lan", os: ubuntu, packages: [ [ "libssl3t64", "3.5.5-1ubuntu3.1", "openssl" ] ])
    expect(purls(sbom!("cyclonedx", "/hosts/#{noble.id}/sbom"))).to eq([ "pkg:deb/ubuntu/libssl3t64@3.5.5-1ubuntu3.1?arch=amd64&distro=ubuntu-26.04&upstream=openssl" ])
    other = debian_host(hostname: "vm-03.example.lan", os: ubuntu.merge("version_id" => "24.04"), packages: [ [ "bash", "5.2-1", nil ] ])
    document = sbom!("spdx", "/hosts/#{other.id}/sbom")
    expect(purls(document)).to eq([ "pkg:deb/ubuntu/bash@5.2-1?arch=amd64&distro=ubuntu-24.04&upstream=bash" ])
    expect(facts(document)).to include([ "caveat", "distribution_not_in_profile" ], [ "vendor-packages-known", "false" ])
  end

  it "has the package report's time as its timestamp, not the request's, and never one after the report arrived" do
    HostPackageSet.where(host:).update_all(collected_at: Time.utc(2026, 12, 20, 6), received_at: Time.utc(2026, 12, 20, 6, 5))
    expect(sbom!("cyclonedx")["metadata"]["timestamp"]).to eq("2026-12-20T06:00:00Z")
    expect(sbom!("spdx")["creationInfo"]["created"]).to eq("2026-12-20T06:00:00Z")
    HostPackageSet.where(host:).update_all(collected_at: Time.utc(2036, 1, 1)) # an agent whose clock is ahead
    document = sbom!("cyclonedx")
    expect(document["metadata"]["timestamp"]).to eq("2026-12-20T06:05:00Z")
    expect(facts(document)).to include([ "package-report-received-at", "2026-12-20T06:05:00Z" ])
    Sbom::FORMATS.each_key do |format|
      made = travel_to(Time.utc(2027, 1, 5, 9)) { facts(sbom!(format)) }
      expect(made).to include([ "timestamp-is", "package-report" ], [ "generated-at", "2027-01-05T09:00:00Z" ])
    end
    expect(document["serialNumber"]).not_to eq(sbom!("cyclonedx")["serialNumber"])
  end

  describe "packages from a vendor's repository" do
    let(:packages) { [ [ "bash", "5.2.37-2", nil ], [ "docker-ce", "5:29.1.3-1~debian.13~trixie", nil ], [ "postgresql-18", "18.1-1.pgdg13+2", nil ] ] }
    let(:docker) { "docker-ce amd64 5:29.1.3-1~debian.13~trixie download.docker.com" }

    it "keeps them, with their repository in the package URL and as their supplier" do
      vendor_packages!(host, docker, "postgresql-18 amd64 18.1-1.pgdg13+2 apt.postgresql.org")
      document = sbom!("cyclonedx")
      bash, engine, database = document["components"].drop(1)
      expect(bash.keys).to eq(%w[type bom-ref name version purl])
      expect(engine).to include("purl" => "pkg:deb/debian/docker-ce@5:29.1.3-1~debian.13~trixie?arch=amd64&distro=debian-13&repository_url=https:%2F%2Fdownload.docker.com%2Flinux%2Fdebian&upstream=docker-ce",
                                "supplier" => { "name" => "Docker", "url" => [ "https://download.docker.com/linux/debian" ] },
                                "properties" => [ { "name" => "fleet-security:vendor-repository", "value" => "https://download.docker.com/linux/debian" } ])
      expect(database["supplier"]["name"]).to eq("PostgreSQL PGDG")
      expect(facts(document)).to include([ "vendor-packages-known", "true" ], [ "caveat", "vendor_packages_untracked" ])
      expect(sbom!("spdx")["packages"].drop(2).map { |package| package.values_at("supplier", "comment") })
        .to eq([ [ "NOASSERTION", nil ], [ "Organization: Docker", "fleet-security:vendor-repository=https://download.docker.com/linux/debian" ],
                 [ "Organization: PostgreSQL PGDG", "fleet-security:vendor-repository=https://apt.postgresql.org/pub/repos/apt" ] ])
    end

    it "says that their origin is not known without a readable, current config report, and claims none" do
      expect(facts(sbom!("cyclonedx"))).to include([ "vendor-packages-known", "false" ], [ "caveat", "baseline_unknown" ])
      config = vendor_packages!(host, docker, at: 1.hour.ago) # of the machine before the host's credential
      expect(facts(sbom!("cyclonedx"))).to include([ "vendor-packages-known", "false" ])
      expect(response.body).not_to include("supplier")
      config.update!(collected_at: 4.days.ago, received_at: Time.current) # over the age a baseline fact is good for
      expect(facts(sbom!("cyclonedx"))).to include([ "vendor-packages-known", "false" ])
      config.update!(collected_at: Time.current, received_at: Time.current, facts: config.facts.merge("apt.vendor_packages" => { "state" => "unreadable", "reason" => "too many" }))
      document = sbom!("cyclonedx")
      expect(facts(document)).to include([ "vendor-packages-known", "false" ])
      expect(document["components"].drop(1)).to all(not_include("supplier"))
    end

    it "does not mark another version of a package, which may come from elsewhere" do
      vendor_packages!(host, "docker-ce amd64 5:28.0.0-1~debian.13~trixie download.docker.com")
      expect(sbom!("cyclonedx")["components"].drop(1)).to all(not_include("supplier"))
    end
  end

  it "says that the list is incomplete when the report left packages out, or the host has snaps" do
    report_packages(host, packages, skipped: [ { "name" => "nginx", "reason" => "half-installed" } ])
    document = sbom!("cyclonedx")
    expect(document["compositions"].first["aggregate"]).to eq("incomplete")
    expect(facts(document)).to include([ "skipped-packages", "1" ])
    snappy = debian_host(hostname: "vm-02.example.lan", os: ubuntu, packages: [ [ "bash", "5.2-1", nil ] ])
    host_config!(snappy, at: Time.current).then { |config| config.update!(facts: config.facts.merge("snaps.count" => { "state" => "ok", "value" => 2 })) }
    expect(sbom!("cyclonedx", "/hosts/#{snappy.id}/sbom")["compositions"].first["aggregate"]).to eq("incomplete")
  end

  describe "a host whose packages are not known" do
    it "is an error with the reason, never an empty SBOM, also when an earlier list could be read" do
      unavailable!("no_package_report", "/hosts/#{create(:host, :active).id}/sbom")
      report_packages(host, [], manager: "unreadable", unsupported_reason: "the dpkg database is locked")
      unavailable!("package_database_unreadable")
      report_packages(host, [], manager: "unsupported", unsupported_reason: "no dpkg")
      unavailable!("unsupported_package_manager")
      report_packages(host, [])
      unavailable!("no_packages_reported")
      report_packages(host, packages)
      expect(purls(sbom!("cyclonedx")).size).to eq(3)
    end

    it "is an error before the distribution is known, and while a re-enrolled machine has not reported" do
      silent = enrolled_host(hostname: "vm-02.example.lan").first
      report_packages(silent, packages)
      unavailable!("distribution_unknown", "/hosts/#{silent.id}/sbom")
      unnamed = debian_host(hostname: "vm-03.example.lan", os: ubuntu.merge("id" => "linux mint"), packages:)
      unavailable!("distribution_unknown", "/hosts/#{unnamed.id}/sbom")
      host.agent_credentials.update_all(created_at: 1.day.ago)
      Enrollment::IssueToken.call(host:, actor: Audit::SYSTEM)
      unavailable!("reenrolled")
    end

    it "is a server fault, not a short SBOM, when the stored list is not whole" do
      PackageChunkEntry.where(package_chunk_id: PackageStore.chunk_ids_of(HostPackageSet.find_by!(host:).package_set_id), name: "bash").delete_all
      read(path)
      expect_refusal(:internal_server_error, "internal_error")
    end
  end

  it "gives a retired host's last packages, and says that it is retired" do
    host.retire!(actor: Audit::SYSTEM)
    expect(facts(sbom!("cyclonedx"))).to include([ "enrollment-state", "retired" ])
  end

  it "needs sbom:read, which no other scope gives and which gives no other, checked before any lookup" do
    others = ServiceCredentials.create!(name: "Everything else", scopes: ServiceCredential::SCOPES - %w[sbom:read], expiry: "90d", actor: Audit::SYSTEM).plaintext
    [ path, "/hosts/999999999/sbom" ].each do |target|
      read(target, as: others)
      expect_refusal(:forbidden, "scope_required")
    end
    read("/hosts/#{host.id}/packages")
    expect_refusal(:forbidden, "scope_required")
    read("/hosts/999999999/sbom")
    expect_refusal(:not_found, "not_found")
  end

  it "is limited to 30 a minute for each credential, below the limit on reads" do
    limit = OperatorApi.config.sbom_rate_limit[:to]
    expect(limit).to eq(30)
    missing = "/hosts/999999999/sbom" # counted before any lookup
    limit.times { read(missing) }
    expect_refusal(:not_found, "not_found")
    read(missing)
    expect_refusal(:too_many_requests, "rate_limited")
    expect(response.headers["Retry-After"]).to eq("60")
  end

  it "refuses a format or a parameter it does not have" do
    [ "xml", "", "CycloneDX" ].each do |format|
      read(path, { format: })
      expect_refusal(:bad_request, "validation_failed")
    end
    read(path, { formt: "spdx" })
    expect_refusal(:unprocessable_content, "invalid_request")
  end

  it "stays valid with whatever text an agent can send as a version or an os-release" do
    hostile = debian_host(hostname: "vm-02.example.lan", os: ubuntu.merge("version_id" => %("26"&<\u2028>)), packages: [ [ "a+b", %q(1"\\},{"x":"?a=b&c#d@e), "c+d" ], [ "b", "1%41", nil ] ])
    Sbom::FORMATS.each_key do |format|
      document = sbom!(format, "/hosts/#{hostile.id}/sbom")
      expect(purls(document)).to eq([ "pkg:deb/ubuntu/a%2Bb@1%22%5C%7D%2C%7B%22x%22:%22%3Fa%3Db%26c%23d%40e?arch=amd64&distro=ubuntu-%2226%22%26%3C%E2%80%A8%3E&upstream=c%2Bd",
                                      "pkg:deb/ubuntu/b@1%2541?arch=amd64&distro=ubuntu-%2226%22%26%3C%E2%80%A8%3E&upstream=b" ])
    end
  end

  # The most packages a report can have (docs/api packages.request).
  it "streams 20,000 packages in pieces, in the statements it takes for 3" do
    path # the host, before the count
    Sbom::FORMATS.each_key do |format|
      report_packages(host, packages)
      few = statements { read(path, { format: }) }
      report_packages(host, Array.new(20_000) { |i| [ "package-#{i}", "1:#{i}.0+dfsg-1", "source-#{i / 3}" ] })
      many = statements { read(path, { format: }) }
      expect(response).to have_http_status(:ok)
      expect(many.size).to eq(few.size), -> { (many - few).join("\n") }
      expect(purls(document).uniq.size).to eq(20_000)
    end

    # Through the whole stack: no middleware reads the document whole, and it is made without the database.
    Sbom::FORMATS.each_key do |format|
      env = Rack::MockRequest.env_for("http://#{HostSeparation.agent_host}/api/operator/v1#{path}?format=#{format}", "HTTP_AUTHORIZATION" => "Bearer #{credential}")
      status, headers, body = Rails.application.call(env)
      expect([ status, headers["etag"], headers["content-length"], body.respond_to?(:to_ary) ]).to eq([ 200, nil, nil, false ])
      sizes = []
      expect(statements { body.each { |text| sizes << text.bytesize } }).to eq([])
      body.close
      expect(sizes.size).to be > 80
      expect(sizes.max).to be < 200.kilobytes
    end
  end
end
