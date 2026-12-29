require "rails_helper"

# A host's installed packages and CIS-aligned results through the operator API (API-FINDINGS #553, ADR 0041).
RSpec.describe "Operator API host packages and CIS results", type: :request do
  include OperatorReads

  describe "GET /hosts/:id/packages" do
    let(:host) { debian_host(hostname: "vm-01.example.lan", packages: [ [ "libssl3t64", "3.5.0-1", "openssl" ], [ "openssl", "3.5.0-1", nil ], [ "bash", "5.2-1", "bash" ], [ "libc6", "2.41-1", "glibc", "i386" ] ]) }
    let(:path) { "/hosts/#{host.id}/packages" }

    def names(answer) = answer["packages"].map { |package| package["name"] }

    it "pages the latest report's packages by name, with filters and the caveats that are about them" do
      answers = pages(path, "host-packages.response", limit: 3)
      expect(answers.map { |answer| names(answer) }).to eq([ %w[bash libc6 libssl3t64], %w[openssl] ])
      expect(answers.first).to include("known" => true, "not_known_because" => nil, "unreadable" => false, "package_count" => 4, "skipped_count" => 0)
      expect(answers.last["packages"]).to eq([ { "name" => "openssl", "architecture" => "amd64", "version" => "3.5.0-1", "source_package" => "openssl" } ])
      expect(answers.first["host"]).to eq("id" => host.id, "hostname" => "vm-01.example.lan", "enrollment_state" => "active",
                                          "package_report_received_at" => HostPackageSet.find_by!(host:).received_at.utc.iso8601, "caveats" => [ { "code" => "baseline_unknown", "scope" => "host" } ])
      expect(names(read!(path, "host-packages.response", source: "openssl"))).to eq(%w[libssl3t64 openssl])
      expect(names(read!(path, "host-packages.response", name: "bash"))).to eq(%w[bash])
      expect(names(read!(path, "host-packages.response", architecture: "i386"))).to eq(%w[libc6])
      expect(names(read!(path, "host-packages.response", name: "nginx"))).to eq([])
    end

    it "never mixes two package lists: once the host sends another, the next page says to start again" do
      cursor = read!(path, "host-packages.response", limit: 1)["next_cursor"]
      report_packages(host, [ [ "bash", "5.3-1", "bash" ], [ "zlib1g", "1.3-1", "zlib" ] ])
      read(path, { limit: 1, cursor: })
      expect_refusal(:conflict, "resync_required")
    end

    it "gives null, never an empty list, when the packages of the current machine are not known, and says why" do
      expect(read!("/hosts/#{create(:host, :active).id}/packages", "host-packages.response")).to include("known" => false, "not_known_because" => "no_package_report", "packages" => nil, "package_count" => nil)
      report_packages(host, [], manager: "unreadable", unsupported_reason: "the dpkg database is locked")
      expect(read!(path, "host-packages.response")).to include("known" => true, "unreadable" => true, "package_count" => 4) # the last one that was read
      unread = debian_host(hostname: "vm-02.example.lan", packages: nil)
      report_packages(unread, [], manager: "unreadable", unsupported_reason: "the dpkg database is locked")
      expect(read!("/hosts/#{unread.id}/packages", "host-packages.response")).to include("known" => false, "not_known_because" => "package_database_unreadable")
      report_packages(host, [], manager: "unsupported", unsupported_reason: "no dpkg")
      expect(read!(path, "host-packages.response")).to include("known" => false, "not_known_because" => "unsupported_package_manager", "packages" => nil)
    end

    it "does not give the previous machine's packages while a host is being re-enrolled" do
      host.agent_credentials.update_all(created_at: 1.day.ago)
      Enrollment::IssueToken.call(host:, actor: Audit::SYSTEM)
      expect(read!(path, "host-packages.response")).to include("known" => false, "not_known_because" => "reenrolled", "packages" => nil)
    end

    it "takes the same statements for 4 packages and 300" do
      path # the host, before the count
      few = statements { read!(path, "host-packages.response") }
      report_packages(host, Array.new(300) { |i| [ "package-#{i}", "1.0-1", "source-#{i}" ] })
      expect(statements { expect(read!(path, "host-packages.response", limit: 500)["packages"].size).to eq(300) }.size).to eq(few.size)
    end
  end

  describe "GET /hosts/:id/cis-results" do
    let(:host) { enrolled_host(hostname: "vm-01.example.lan").first.tap { |h| record_inventory(h) } }
    let(:rules) { compliance_rules(1).values.flatten } # critical-0, high-0, medium-0, low-0
    let(:path) { "/hosts/#{host.id}/cis-results" }

    before { rules }

    def results(answer) = answer["results"].to_h { |row| row.values_at("rule", "result") }

    it "gives the compliance read's rows and evaluation, by rule key in pages, with filters" do
      cis_results!(host, rules[0] => "pass", rules[1] => "fail", rules[2] => "not_readable")
      host_config!(host)
      CisResult.where(host:, result: "not_readable").update_all(reason: "The agent reported this fact as unreadable.")
      answers = pages(path, "cis-results.response", limit: 3)
      expect(answers.map { |answer| results(answer) }).to eq([ { "critical-0" => "pass", "high-0" => "fail", "low-0" => "not_evaluated" }, { "medium-0" => "not_readable" } ])
      expect(answers.last["results"].first).to include("severity" => "medium", "rule_version" => 1, "reason" => "The agent reported this fact as unreadable.", "evaluated_at" => be_present)
      read("/hosts/#{host.id}/compliance")
      expect(answers.first.slice("evaluated", "evaluated_at", "config_report_received_at", "score", "caveats"))
        .to eq(json["cis"].slice("evaluated", "evaluated_at", "config_report_received_at", "score", "caveats"))
      expect(answers.first["host"]).to include("id" => host.id, "distribution" => json["distribution"])
      expect(results(read!(path, "cis-results.response", result: "fail"))).to eq("high-0" => "fail")
      expect(results(read!(path, "cis-results.response", severity: "low"))).to eq("low-0" => "not_evaluated")
      expect(response.body).not_to include(rules[3].current_version.title)
    end

    it "marks the failures an exception covers now, and names no host, which needs hosts:read" do
      cis_results!(host, rules[0] => "fail", rules[1] => "fail", rules[2] => "pass")
      rules.first(3).each { |rule| CisExceptions.record!(rule:, actor: Audit::SYSTEM, params: { host_id: host.id, reason: "This is what the host is for.", expires_on: 9.days.from_now.to_date.iso8601 }) }
      CisException.find_by!(cis_rule: rules[1]).update!(suspended_at: Time.current, suspended_severity: "critical")
      marks = read!(path, "cis-results.response")["results"].to_h { |row| [ row["rule"], row["excepted"] ] }
      expect(marks).to eq("critical-0" => true, "high-0" => false, "medium-0" => false, "low-0" => false)
      expect(response.body).not_to include(host.hostname)
      read("/hosts/#{host.id}/compliance")
      expect(json["cis"]["excepted_rules"]).to eq([ "critical-0" ])
    end

    it "gives null, never a list, for a host that is not evaluated, and refuses what it does not take" do
      expect(read!(path, "cis-results.response")).to include("evaluated" => false, "results" => nil, "evaluated_at" => nil, "score" => nil, "caveats" => include({ "code" => "not_evaluated", "scope" => "host" }))
      read(path, { result: "passed" })
      expect_refusal(:bad_request, "validation_failed")
      read(path, { updated_since: "x" })
      expect_refusal(:unprocessable_content, "invalid_request")
    end

    it "takes the same statements for 4 rules and 40" do
      cis_results!(host, rules[0] => "pass")
      few = statements { read!(path, "cis-results.response") }
      define_cis_rules(*Array.new(36) { |i| cis_rule_hash(key: "more-#{i}") })
      expect(statements { read!(path, "cis-results.response") }.size).to eq(few.size)
    end
  end
end
