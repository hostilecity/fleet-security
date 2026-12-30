require "rails_helper"

# What each kind of export holds (EXPORT-CSV #556, FR-6.7): the rows its page's filters keep, each with when its host was evaluated, and
# nothing that is not known shown as nothing found.
RSpec.describe Exports::Source do
  include ActiveJob::TestHelper

  before { allow(CisEvaluationJob).to receive(:perform_later) }

  let(:operator) { create(:operator) }

  def host!(name, **attributes) = enrolled_host(name:, hostname: "#{name.parameterize}.example.lan", **attributes).first

  describe "hosts" do
    it "has the hosts of the fleet list's filters, and no count for what was never evaluated" do
      web, db, off = host!("Web", tags: %w[web]), host!("DB", tags: %w[db]), host!("Off", tags: %w[web])
      vulns_evaluated!(web)
      findings!(web, "critical", "low", rule: "F1", kev: true)
      findings!(off, "high")
      vulns_evaluated!(off, state: "not_evaluated", reason: "unsupported_release")
      rows = export_rows(export!("hosts")).index_by { |row| row["host"] }
      expect(rows.keys).to eq(%w[Web DB Off])
      expect(rows["Web"]).to include("vulnerabilities_evaluated" => true, "open_findings" => 2, "open_critical" => 1, "open_high" => 0, "fix_available" => 2, "exposure" => "Known exploited", "tags" => %w[web])
      expect(rows["Web"]["vulnerabilities_evaluated_at"]).to be_present
      expect(rows["DB"]).to include("vulnerabilities_evaluated" => false, "open_findings" => nil, "open_critical" => nil, "exposure" => nil, "work_items" => nil, "cis_evaluated" => false, "cis_failed" => nil, "cis_pass_rate" => nil)
      expect(rows["Off"]).to include("vulnerabilities_evaluated" => false, "not_evaluated_because" => "unsupported_release", "open_findings" => 1)
      { { "tag" => "web" } => %w[Web Off], { "q" => "db" } => %w[DB], { "findings" => "critical" } => %w[Web], { "exposure" => "not_evaluated" } => %w[DB Off],
        { "vulns" => "critical" } => %w[Web], { "vulns" => "not_evaluated" } => %w[DB Off], { "exposure" => "fixes_waiting", "findings" => "fix", "work" => "new_kernel" } => [] }.each do |filters, names|
        expect(export_rows(export!("hosts", filters)).pluck("host")).to eq(names), filters.inspect
        expect(FleetList.new(filters.with_indifferent_access).hosts.map(&:name)).to match_array(names)
      end
    end

    it "drops a filter the list would ignore, so none is claimed" do
      expect(export!("hosts", { "status" => "nonsense", "sort" => "tags" })).to have_attributes(conditions: [], file_stem: "hosts")
    end

    it "says each filter in the list's words" do
      { { q: "web" } => "Search: web", { tag: "web" } => "Tag: web", { status: "stale" } => "Agent: Stale", { distribution: "debian-13" } => "Distribution: Debian 13", { baseline: "deviates" } => "Baseline: Deviates or not known",
        { exposure: "not_evaluated" } => "Exposure: Not evaluated", { exposure: "act_first" } => "Known exploited, or exposed with no fix", { findings: "fix" } => "Findings: Fix available", { work: "reboot" } => "Reboot waiting",
        { vulns: "not_evaluated" } => "Exposure: Not evaluated", { vulns: "critical" } => "Findings: Critical severity", { silent: "or_not_evaluated" } => "Silent for over a day, or not evaluated", { recovery: "missing" } => "Recovery mode not set up", { restarts: "loop" } => "Agent restarted more than 3 times in 24 hours", { fix: "openssl" } => "Fix waiting in openssl",
        { silent: "day" } => "Silent for over a day" }.each do |filters, words|
        expect(Exports::Hosts.new(filters).conditions).to eq([ words ])
      end
      expect(Exports::Hosts.new({ fix: "known_exploited" }).conditions).to eq([ "Update for a known exploited flaw" ])
      allow(LikelyTerminated).to receive(:cutoff).and_return(30.days.ago)
      expect(Exports::Hosts.new({ terminated: "likely" }).conditions).to eq([ "Agent: Likely terminated" ])
      source = Exports::Hosts.new
      allow(source).to receive(:filters).and_return({ "new_one" => "some_thing" })
      expect(source.conditions).to eq([ "New one: some thing" ])
    end

    it "names the silent hosts, and those a filter of findings leaves out because nothing is known of them" do
      now, old, bare = host!("Now"), host!("Old"), host!("Bare")
      [ now, old ].each { |host| vulns_evaluated!(host) && findings!(host, "critical", rule: "F1") }
      heard!(now, bare)
      heard!(old, at: 9.days.ago)
      export = export!("hosts", { vulns: "critical" })
      expect(export_rows(export).to_h { |row| row.values_at("host", "silent") }).to eq("Now" => false, "Old" => true)
      expect([ gap(export, "silent"), gap(export, "left_out"), export.incomplete? ]).to eq([ %w[Old], %w[Bare], true ])
      expect(export.file_name).to start_with("hosts-filtered-incomplete-")
      all = export!("hosts")
      expect([ gap(all, "silent"), gap(all, "left_out"), all.file_name ]).to match([ %w[Old], nil, /\Ahosts-\d/ ])
      expect(gap(export!("hosts", { exposure: "not_evaluated" }), "left_out")).to be_nil
      { exposure: "known_exploited", findings: "critical", work: "nothing_to_install", fix: "openssl" }.each { |name, value| kev_imported! && expect(gap(export!("hosts", { name => value }), "left_out")).to(eq(%w[Bare]), name.to_s) }
      expect(gap(export!("hosts", { exposure: "no_exposure", work: "reboot" }), "left_out")).to eq(%w[Bare])
    end

    # R7 and R8 of the reviews of #639.
    it "names the hosts a filter of findings left out by what was last known of them, and those not triaged yet, each for its reason" do
      now, clean, quiet, dated, untriaged, bare = %w[Now Clean Quiet Dated Untriaged Bare].map { |name| host!(name) }
      (all = [ now, clean, quiet, dated ]).each { |host| vulns_evaluated!(host) }
      findings!(now, "critical", rule: "F1")
      all.drop(1).each { |host| findings!(host, "low", rule: "N4") }
      vulns_evaluated!(untriaged) && findings!(untriaged, "critical")
      heard!(now, clean, dated, untriaged, bare)
      heard!(quiet, at: 9.days.ago)
      HostPackageSet.where(host: dated).update_all(received_at: 4.days.ago)
      export = export!("hosts", { exposure: "fixes_waiting" })
      expect(export.gaps.transform_values { |gap| gap["names"] }).to include("left_out" => %w[Bare], "not_triaged" => %w[Untriaged], "left_out_old" => %w[Dated Quiet])
      expect(export).to be_incomplete
      expect(ApplicationController.helpers.export_gaps(export)).to include(
        "Bare is not in it: it is not evaluated, so whether it matches is not known.", "Untriaged is not in it: its findings are not triaged yet, so whether it matches is not known.",
        "Dated and Quiet are not in it: they did not match when last known. They are silent or their package reports are old, so they may match now."
      )
      expect(export!("hosts", { tag: "none", findings: "critical" }).gaps).to eq({}) # another filter left them out
    end

    # Review of #671, S2.
    it "knows the severities of a host that is not triaged yet, and names it only where something else decides" do
      host = host!("Untriaged")
      heard!(host)
      vulns_evaluated!(host) && findings!(host, "critical")
      expect(export!("hosts", { findings: "critical" })).to have_attributes(row_count: 1, gaps: {})
      %w[high medium low unknown].each { |severity| expect(export!("hosts", { findings: severity })).to have_attributes(row_count: 0, gaps: {}, incomplete?: false) }
      expect(export!("hosts", { findings: "high", work: "reboot" }).gaps).to eq({})
      [ { findings: "critical", work: "reboot" }, { findings: "fix" }, { exposure: "fixes_waiting" } ].each { |filters| expect(gap(export!("hosts", filters), "not_triaged")).to(eq(%w[Untriaged]), filters.to_s) }
    end

    # Review of #671, S3.
    it "names a host whose reboot state is not known where a filter asks for it" do
      done, unsure, busy, quiet = %w[Done Unsure Busy Quiet].map { |name| host!(name) }
      all = [ done, unsure, busy, quiet ].each { |host| vulns_evaluated!(host) }
      [ done, unsure, quiet ].each { |host| findings!(host, "low", rule: "N4") }
      findings!(busy, "critical", rule: "F1")
      heard!(*all.first(3))
      heard!(quiet, at: 9.days.ago)
      [ unsure, busy, quiet ].each { |host| HostApplicability.create!(host:, reboot_unknown_reason: "permission denied") }
      export = export!("hosts", { work: "nothing_to_install" })
      expect(export_rows(export).pluck("host")).to eq(%w[Done])
      expect(export.gaps.transform_values { |gap| gap["names"] }).to eq("left_out_old" => %w[Quiet], "reboot_unknown" => %w[Unsure]) # Busy has something to install
      expect(export).to be_incomplete
      expect(ApplicationController.helpers.export_gaps(export)).to include("Unsure is not in it: whether it needs a reboot is not known, so whether it matches is not known.")
      expect(gap(export!("hosts", { work: "reboot" }), "reboot_unknown")).to eq(%w[Busy Unsure])
      expect(gap(export!("hosts", { work: "nothing_to_install", exposure: "fixes_waiting" }), "reboot_unknown")).to be_nil
      expect(gap(export!("hosts", { work: "new_kernel" }), "reboot_unknown")).to be_nil
    end

    # R2 of the re-check of #639: the CVE page's rule, whether or not the host is heard from.
    it "names a host that is heard from with an old package report" do
      now, dated = host!("Now"), host!("Dated")
      heard!(now, dated)
      HostPackageSet.where(host: dated).update_all(received_at: 4.days.ago)
      export = export!("hosts")
      expect(export_rows(export).to_h { |row| [ row["host"], row.values_at("silent", "package_report_old") ] }).to eq("Now" => [ false, false ], "Dated" => [ false, true ])
      expect(export.gaps).to eq("report_old" => { "count" => 1, "names" => %w[Dated], "days" => 3 })
    end

    # R5 of the re-checks of #639: a host as last known is in the file, one that a filter cannot tell is not. R6: no report yet.
    it "is incomplete only for the hosts it leaves out, and says which have sent no package report yet" do
      fine, fresh, old = host!("Fine"), host!("Fresh"), host!("Old")
      heard!(fine)
      HostLiveness.find_or_initialize_by(host_id: fresh.id).update!(liveness_status: "online", last_seen_at: Time.current)
      heard!(old, at: 9.days.ago)
      vulns_evaluated!(fine)
      findings!(fine, "critical", rule: "F1")
      all = export!("hosts")
      expect([ gap(all, "silent"), gap(all, "no_report"), gap(all, "report_old") ]).to eq([ %w[Old], %w[Fresh], nil ])
      expect(export_rows(all).to_h { |row| row.values_at("host", "package_report_old") }).to eq("Fine" => false, "Fresh" => nil, "Old" => true)
      expect(all).not_to be_incomplete # hosts not evaluated are in it, and say so
      expect(export!("hosts", { silent: "day" })).to have_attributes(row_count: 1, incomplete?: false)
      expect(export!("hosts", { vulns: "critical" })).to be_incomplete
    end

    it "is refused for known exploited while the list of what is was never imported" do
      host!("Web")
      [ { vulns: "known_exploited" }, { exposure: "known_exploited" }, { exposure: "act_first" }, { fix: "known_exploited" } ].each { |filters| expect { export!("hosts", filters) }.to raise_error(Exports::Refused, "unknown") }
      kev_imported!
      expect(export!("hosts", { vulns: "known_exploited" })).to be_done
    end
  end

  describe "findings" do
    it "has every open finding of the active hosts, and says how many hosts are not evaluated" do
      web, new, old, retired = host!("Web"), host!("New"), host!("Old"), host!("Retired")
      [ web, old ].each { |host| vulns_evaluated!(host) }
      heard!(web, new)
      heard!(old, at: Time.utc(2026, 1, 2))
      open = findings!(web, "high", "low")
      findings!(web, "low", state: "resolved")
      findings!(retired, "critical")
      retired.retire!(actor: operator)
      stub_const("Exports::Findings::SIZE", 1)
      export = export!("findings")
      rows = export_rows(export)
      expect(rows.pluck("finding_id")).to eq([ *open.map(&:id), nil, nil ])
      # What is open on these now is not known, though no finding says so.
      expect(rows.last(2).map { |row| row.values_at("host", "state", "note", "last_seen_at", "silent", "severity") })
        .to match([ [ "New", "not_known", "not evaluated", String, false, nil ], [ "Old", "not_known", "silent for over a day; package report older than 3 days", "2026-01-02T00:00:00Z", true, nil ] ])
      expect(rows.last["packages_reported_at"]).to eq("2026-01-02T00:00:00Z")
      expect(rows.first).to include("silent" => false, "note" => nil, "last_seen_at" => String, "packages_reported_at" => String, "host" => "Web", "hostname" => "web.example.lan", "installed_version" => "1.0-1", "state" => "open", "bucket" => nil, "known_exploited" => nil, "host_evaluated" => true)
      expect(rows.first["host_evaluated_at"]).to be_present
      expect(export.gaps).to eq("not_evaluated" => { "count" => 1, "names" => %w[New] }, "silent" => { "count" => 1, "names" => %w[Old] })
    end
  end

  describe "findings of a host with an old package report" do
    it "are followed by a row of the host, and counted without it" do
      fine, dated, bare = host!("Fine"), host!("Dated"), host!("Bare")
      [ fine, dated, bare ].each { |host| vulns_evaluated!(host) }
      heard!(fine, dated, bare)
      findings!(fine, "low")
      findings!(dated, "high")
      expect(export!("findings")).to have_attributes(row_count: 2, host_row_count: 0, gaps: {}, incomplete?: false)
      HostPackageSet.where(host: [ dated, bare ]).update_all(received_at: 20.days.ago)
      export = export!("findings")
      expect(export).to have_attributes(row_count: 2, host_row_count: 2, incomplete?: true, gaps: { "report_old" => { "count" => 2, "names" => %w[Bare Dated], "days" => 3 } })
      expect(export_rows(export).last(2).map { |row| row.values_at("host", "finding_id", "state", "note", "silent", "package_report_old") })
        .to eq([ [ "Dated", nil, "not_known", "package report older than 3 days", false, true ], [ "Bare", nil, "not_known", "package report older than 3 days", false, true ] ])
      expect(export!("host_findings", { host_id: bare.id })).to have_attributes(row_count: 0, host_row_count: 1, incomplete?: true)
      # The same limit as the CVE page's, also when it is changed.
      allow(Setting).to receive(:vulnerability_badges).and_wrap_original { |badges| badges.call.merge(report_max_age: 30.days) }
      expect(export!("findings")).to have_attributes(host_row_count: 0, gaps: {})
    end
  end

  describe "findings that may be missing" do
    it "make the file incomplete, for each reason alone" do
      host = host!("Web")
      vulns_evaluated!(host)
      heard!(host)
      kinds = { "findings" => {}, "host_findings" => { host_id: host.id } }
      names = -> { kinds.map { |kind, filters| export!(kind, filters).then { |export| [ export.gaps.keys, export.incomplete?, export_rows(export).pluck("note") ] } }.uniq }
      expect(names.call).to eq([ [ [], false, [] ] ])
      HostLiveness.where(host_id: host.id).update_all(last_seen_at: 2.days.ago)
      HostPackageSet.where(host:).update_all(received_at: 2.days.ago)
      expect(names.call).to eq([ [ %w[silent], true, [ "silent for over a day" ] ] ])
      HostLiveness.where(host_id: host.id).update_all(last_seen_at: Time.current)
      HostPackageSet.where(host:).update_all(received_at: 4.days.ago)
      expect(names.call).to eq([ [ %w[report_old], true, [ "package report older than 3 days" ] ] ])
      HostPackageSet.where(host:).delete_all
      expect(names.call).to eq([ [ %w[no_report], true, [ "no package report yet" ] ] ])
      heard!(host)
      HostVulnerabilityEvaluation.where(host:).delete_all
      expect(names.call).to eq([ [ %w[not_evaluated], true, [ "not evaluated" ] ] ])
    end
  end

  describe "a host's findings" do
    let(:host) { host!("Web 1; shop") }

    # The tab's own list, by its controller's code, against the file's.
    it "has the findings of the tab's filters" do
      vulns_evaluated!(host)
      heard!(host)
      kev_imported!
      HostApplicability.create!(host_id: host.id, in_use_reported: true, library_scan: "ran", loaded_by_listeners: [], library_scan_received_at: 1.hour.ago)
      fix = findings!(host, "critical", "low", rule: "F1", fixed: "2.0-1", source: "nginx")
      attention = findings!(host, "high", rule: "N1", kev: true)
      untriaged = findings!(host, "medium")
      resolved = findings!(host, "low", state: "resolved")
      findings!(host!("Other"), "critical")
      open = fix + attention + untriaged
      {
        {} => open, { state: "resolved" } => resolved, { state: "all" } => open + resolved, { severity: "low" } => [ fix.last ], { q: "nginx" } => fix, { q: attention.first.package } => attention,
        { signal: "kev" } => attention, { signal: "listening" } => [], { bucket: "fix" } => fix, { bucket: "attention", severity: "low" } => [], { bucket: "untriaged" } => untriaged,
        { state: "all", bucket: "fix" } => fix + resolved, { state: "resolved", bucket: "fix" } => resolved, { severity: "nonsense" } => open, { pro_fix: "only" } => []
      }.each do |filters, findings|
        rows = export_rows(export!("host_findings", { host_id: host.id, **filters }))
        expect(rows.filter_map { |row| row["finding_id"] }).to eq(findings.map(&:id).sort), filters.inspect
      end
    end

    # B1 of the review of #639: a filter of what is not known never reads as "none".
    it "is refused while a filter cannot be applied" do
      vulns_evaluated!(host)
      findings!(host, "critical", "high", rule: "F1")
      record_inventory(host)
      [ { signal: "listening" }, { signal: "kev" }, { signal: "epss" }, { debian: "no_dsa" }, { triage: "deferred_or_ignored" } ].each do |filters|
        expect { export!("host_findings", { host_id: host.id, **filters }) }.to raise_error(Exports::Refused, "unknown"), filters.inspect
      end
      expect(Export.count).to eq(0)
    end

    it "is not made when the filter stops being known before it is written" do
      vulns_evaluated!(host)
      findings!(host, "critical", rule: "F1")
      scan = HostApplicability.create!(host_id: host.id, in_use_reported: true, library_scan: "ran", loaded_by_listeners: [], library_scan_received_at: 1.hour.ago)
      export = Exports.request!(kind: "host_findings", file_format: "csv", filters: { host_id: host.id, signal: "listening" }, operator:)
      scan.update_columns(library_scan_received_at: 2.days.ago)
      Exports.write(export, seconds: 60)
      expect(export.reload).to have_attributes(state: "failed", failure: "unknown", row_count: 0)
    end

    it "says how many findings a filter cannot tell, in the file and beside it" do
      vulns_evaluated!(host)
      heard!(host)
      kev_imported!
      epss_imported!
      findings!(host, "low", rule: "F1")
      findings!(host, "high", "high") # not triaged yet
      findings!(host, "low", state: "resolved")
      { { signal: "kev" } => 2, { bucket: "fix" } => 2, { pro_fix: "only" } => 2, { state: "all", signal: "kev" } => 2, { severity: "low", signal: "kev" } => 0, { signal: "network" } => 3, { signal: "epss" } => 3, {} => 0, { state: "resolved" } => 0 }.each do |filters, count|
        export = export!("host_findings", { host_id: host.id, **filters })
        expect(export.gaps.dig("undecided", "count").to_i).to eq(count), filters.inspect
        expect(export_rows(export).filter_map { |row| row["note"] }).to eq(count.zero? ? [] : [ "findings left out, not known whether they match the filters: #{count}" ]), filters.inspect
        expect(export.incomplete?).to be(count.positive?)
      end
    end

    it "applies Debian's and Ubuntu's own filters while their triage is current" do
      record_inventory(host)
      vulns_evaluated!(host)
      findings!(host, "low", rule: "F1")
      release = DebianTriage::Releases.tracker_release(host.reload.inventory.stable["os"])
      allow(DebianTriage::Freshness).to receive(:statuses).and_return([ instance_double(DebianTriage::Freshness::Status, tracker: release.first, release: release.last, never?: false, stale: false) ])
      expect(export!("host_findings", { host_id: host.id, debian: "no_dsa" })).to be_done
      expect { export!("host_findings", { host_id: host.id, triage: "deferred_or_ignored" }) }.to raise_error(Exports::Refused)
      ubuntu = debian_host(name: "Ubuntu", os: { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" })
      release = DebianTriage::Releases.tracker_release(ubuntu.reload.inventory.stable["os"])
      allow(DebianTriage::Freshness).to receive(:statuses).and_return([ instance_double(DebianTriage::Freshness::Status, tracker: release.first, release: release.last, never?: false, stale: false) ])
      expect(export!("host_findings", { host_id: ubuntu.id, triage: "deferred_or_ignored" })).to have_attributes(state: "done", conditions: [ "Fix deferred or not planned by Ubuntu" ])
    end

    it "says each filter in the tab's words" do
      words = ->(**filters) { Exports::HostFindings.new({ host_id: host.id, **filters }).conditions }
      expect(words.(severity: "low", bucket: "low_risk", signal: "epss", debian: "no_dsa", pro_fix: "only", q: "ssl")).to eq(
        [ "Severity: low", "Bucket: Low risk", "Exploit score of 10% or more", "No security update planned by Debian", "Fix only in Ubuntu Pro", "Search: ssl" ])
      expect(words.(bucket: "untriaged")).to eq([ "Bucket: Not triaged yet" ])
    end

    it "names the host in the title and the file, and says when it is not evaluated" do
      export = export!("host_findings", { host_id: host.id, severity: "low" })
      expect(export).to have_attributes(title: "Open findings on Web 1; shop", file_stem: "findings-web-1-shop-open-filtered", conditions: [ "Severity: low" ], gaps: { "not_evaluated" => { "count" => 1, "names" => [ host.name ] } }, row_count: 0, host_row_count: 1)
      expect(export_rows(export).sole).to include("finding_id" => nil, "state" => "not_known", "note" => "not evaluated; silent for over a day; no package report yet")
      expect(export.file_name).to start_with("findings-web-1-shop-open-filtered-incomplete-")
      vulns_evaluated!(host)
      heard!(host)
      expect(export!("host_findings", { host_id: host.id })).to have_attributes(row_count: 0, gaps: {}, file_stem: "findings-web-1-shop-open")
    end

    it "is not made for a host that is not there" do
      expect { export!("host_findings", { host_id: 0 }) }.to raise_error(ActiveRecord::RecordNotFound)
    end
  end

  describe "a CVE's hosts" do
    let(:cve) { "CVE-2099-0001" }

    it "has the hosts of the page's list, and counts those not known" do
      vm = ->(name, version) { debian_host(name:, hostname: "#{name.parameterize}.example.lan", packages: [ [ "openssl", version, "openssl" ], [ "libssl3", version, "openssl" ] ]) }
      hit, fine = vm.("Hit", "3.5.0-1"), vm.("Fine", "3.5.1-1+deb13u1")
      host!("New")
      import_advisories(osv_record(id: "DEBIAN-#{cve}", fixed: "3.5.1-1+deb13u1"), full: true)
      perform_evaluation_jobs
      VulnerabilityMatcher.match!(Host.in_fleet.ids)

      export = export!("cve_hosts", { cve: cve.downcase, hosts: "affected" })
      expect(export).to have_attributes(title: "Hosts affected by #{cve}", file_stem: "cve-2099-0001-affected-hosts", gaps: { "not_known" => { "count" => 1, "names" => %w[New] } })
      row = export_rows(export).sole
      expect(row).to include("host_id" => hit.id, "cve" => cve, "answer" => "affected", "open_findings" => 2, "packages" => %w[libssl3 openssl], "installed_versions" => [ "3.5.0-1" ],
                             "fixed_versions" => [ "3.5.1-1+deb13u1" ], "host_evaluated" => true)
      expect(row["host_evaluated_at"]).to be_present
      expect(export_rows(export!("cve_hosts", { cve:, hosts: "not_affected" })).sole).to include("host_id" => fine.id, "answer" => "not_affected", "open_findings" => 0, "known_exploited" => nil)
      unknown = export!("cve_hosts", { cve:, hosts: "not_known" })
      expect(export_rows(unknown).sole).to include("host" => "New", "answer" => "not_known", "not_known_because" => "not_evaluated", "host_evaluated" => false, "host_evaluated_at" => nil)
      expect(unknown.gaps).to eq("silent" => { "count" => 1, "names" => %w[New] })
      expect(row).to include("silent" => false, "known_exploited" => nil).or include("known_exploited" => false)
    end

    it "says what was decided about a host's findings, and whether it still holds" do
      host = debian_host(name: "Hit", hostname: "hit.example.lan", packages: [ [ "openssl", "3.5.0-1", "openssl" ] ])
      import_advisories(osv_record(id: "DEBIAN-#{cve}", fixed: "3.5.1-1"), full: true)
      VulnerabilityMatcher.match!([ host.id ])
      decision = FindingDecision.create!(host:, advisory: Advisory.sole, kind: "accepted", reason: "Accepted for the example.", expires_on: Date.current + 5, created_by: operator, evidence: {})
      said = -> { export_rows(export!("cve_hosts", { cve: })).sole["decision"] }
      expect(said.call).to eq("accepted")
      travel_to(6.days.from_now) { expect(said.call).to eq("past its last day") }
      decision.update_columns(ended_at: Time.current, ended_why: "suspended")
      expect(said.call).to eq("suspended")
    end

    it "is incomplete only for the hosts it leaves out" do
      old = host!("Old")
      heard!(old, at: 9.days.ago)
      export = export!("cve_hosts", { cve:, hosts: "not_known" })
      expect([ gap(export, "silent"), export.row_count, export.incomplete? ]).to eq([ %w[Old], 1, false ])
      expect(export!("cve_hosts", { cve:, hosts: "affected" })).to have_attributes(row_count: 0, incomplete?: true, gaps: { "not_known" => { "count" => 1, "names" => %w[Old] } })
    end

    it "walks a list in batches" do
      stub_const("Exports::CveHosts::SIZE", 2)
      hosts = Array.new(5) { |i| host!("Host #{i}") }
      expect(export_rows(export!("cve_hosts", { cve:, hosts: "not_known" })).pluck("host_id")).to eq(hosts.map(&:id))
    end
  end

  describe "CIS results" do
    it "has each check on each host of the filters, one with no result included, with its exception" do
      rules = compliance_rules(1).values.flatten
      high, low = rules.find { |rule| rule.current_version.severity == "high" }, rules.find { |rule| rule.current_version.severity == "low" }
      web, bare = host!("Web", tags: %w[web]), host!("Bare")
      [ web, bare ].each { |host| record_inventory(host) }
      host_config!(web)
      cis_results!(web, high => "fail", low => "pass")
      CisExceptions.record!(rule: high, actor: operator, params: { host_id: web.id, reason: "It is what this host is for.", expires_on: (Date.current + 5).iso8601 }, stepped_up: true)
      rows = export_rows(export!("cis_results", { tag: "web" })).index_by { |row| row["check"] }
      expect(rows.size).to eq(rules.size)
      expect(rows[high.key]).to include("host" => "Web", "result" => "fail", "excepted" => true, "severity" => "high", "title" => high.current_version.title)
      expect(rows[high.key]["evaluated_at"]).to be_present
      expect(rows[low.key]).to include("result" => "pass", "excepted" => nil)
      expect(rows.except(high.key, low.key).values.pluck("result", "evaluated_at").uniq).to eq([ [ "not_evaluated", nil ] ])
      all = export_rows(export!("cis_results"))
      expect(all.pluck("host_id").tally).to eq(web.id => rules.size, bare.id => rules.size)
      expect(all.select { |row| row["host"] == "Bare" }.pluck("result").uniq).to eq(%w[not_evaluated])
      high_only = export!("cis_results", { cis: "high" })
      expect(high_only).to have_attributes(row_count: rules.size, conditions: [ "Hosts with high failures, all their checks" ])
      expect([ gap(high_only, "left_out"), gap(high_only, "silent") ]).to eq([ %w[Bare], %w[Web] ])
      expect(rows[high.key]).to include("silent" => true, "last_seen_at" => nil, "packages_reported_at" => nil)
      expect(gap(export!("cis_results", { status: "not_evaluated" }), "left_out")).to be_nil
      expect(Exports::CisResults.new({ q: "we", tag: "web", distribution: "debian-13", status: "attention" }).conditions).to eq([ "Search: we", "Tag: web", "Distribution: Debian 13", "Hosts: has open failures" ])
    end
  end

  describe "CIS results as last known, or with none" do
    it "is incomplete for a host with no result, not for one that is silent" do
      rule = compliance_rules(1).values.flatten.first
      old = host!("Old")
      heard!(old, at: 9.days.ago)
      cis_results!(old, rule => "fail")
      expect(export!("cis_results")).to have_attributes(gaps: { "silent" => { "count" => 1, "names" => %w[Old] } }, incomplete?: false)
      heard!(host!("Bare"))
      all = export!("cis_results")
      expect([ gap(all, "no_result"), all.incomplete?, all.file_name ]).to match([ %w[Bare], true, /\Acis-results-incomplete-/ ])
      expect(export!("cis_results", { status: "not_evaluated" })).to have_attributes(gaps: {}, incomplete?: false) # what was asked for
      failed = export!("cis_results", { status: "attention" })
      expect([ gap(failed, "left_out"), gap(failed, "no_result"), failed.incomplete? ]).to eq([ %w[Bare], nil, true ])
    end
  end

  describe "exceptions" do
    it "has the view's, of one check or all" do
      first, second = compliance_rules(1).values.flatten.first(2)
      host = host!("Web")
      record = ->(rule, **target) { CisExceptions.record!(rule:, actor: operator, params: { **target, reason: "=HYPERLINK(\"x\") is why", expires_on: (Date.current + 5).iso8601 }, stepped_up: true).exception }
      by_host, by_tag = record.(first, host_id: host.id), record.(second, tag: "web")
      expect(Exports::CisExceptions.new({ rule: first.id }).conditions).to eq([ "Check: #{first.current_version.title}" ])
      expect(export_rows(export!("exceptions")).pluck("exception_id")).to eq([ by_host.id, by_tag.id ])
      row = export_rows(export!("exceptions", { rule: first.id })).sole
      expect(row).to include("check" => first.key, "applies_to" => "Web", "host_id" => host.id, "tag" => nil, "state" => "in force", "added_by" => operator.email, "until" => (Date.current + 5).iso8601)
      CisExceptions.end!(by_host, actor: operator)
      ended = export!("exceptions", { view: "ended" }, file_format: "csv")
      expect(ended).to have_attributes(title: "Ended exceptions", row_count: 1)
      expect(export_text(ended)).to include(%("'=HYPERLINK(""x"") is why"))
    end
  end

  describe "the audit log" do
    it "names each kind of actor and target, and nothing that is gone" do
      host, rule = host!("Web"), compliance_rules(1).values.flatten.first
      credential = ServiceCredentials.create!(name: "SIEM", scopes: %w[hosts:read], expiry: "90d", actor: operator).record
      Setting.update_liveness_thresholds!(online_minutes: 5, stale_minutes: 15, actor: operator)
      setting = Setting.find_by!(key: "liveness.online_threshold_minutes")
      allowed = OperatorAllowlistEntry.allow!("new@example.com", actor: operator)
      request = OnboardingRequest.new(id: 987_654)
      write = lambda do |actor, target_type, target_id|
        actor_type, actor_id = Audit.actor_columns(actor)
        AuditEntry.create!(actor_type:, actor_id:, action: Audit::Actions::HOST_EDITED, target_type:, target_id:, changeset: {}).id
      end
      wanted = {
        write.(host, "Host", host.id) => %w[Web Web], write.(credential, "Operator", operator.id) => [ "SIEM", operator.email ], write.(Audit::SYSTEM, "CisRule", rule.id) => [ nil, rule.key ],
        write.(operator, "ServiceCredential", credential.id) => [ operator.email, "SIEM" ], write.(operator, "Setting", setting.id) => [ operator.email, setting.key ],
        write.(operator, "OperatorAllowlistEntry", allowed.id) => [ operator.email, "new@example.com" ], write.(operator, "OnboardingRequest", request.id) => [ operator.email, nil ]
      }
      rows = export_rows(export!("audit_log")).index_by { |row| row["entry_id"] }
      expect(rows.slice(*wanted.keys).transform_values { |row| row.values_at("actor", "target") }).to eq(wanted)
    end

    it "has the entries of the page's filters, newest first, with who and what they name" do
      host = host!("Web")
      Host.transaction { Audit.record(actor: operator, action: Audit::Actions::HOST_EDITED, target: host, changes: { "notes" => [ nil, "=1+1" ] }) }
      stub_const("Exports::AuditLog::SIZE", 2)
      filters = { "target" => "web" }
      rows = export_rows(export!("audit_log", filters))
      expect(rows.pluck("entry_id")).to eq(AuditLog.new(filters.with_indifferent_access).page.entries.map(&:id))
      expect(rows.size).to be >= 3
      expect(rows.first).to include("actor" => operator.email, "action" => "host.edited", "action_name" => "Host edited", "target" => "Web", "changes" => { "notes" => [ nil, "=1+1" ] })
      expect(export_rows(export!("audit_log", { "action" => "host.edited" })).size).to eq(1)
      words = ->(**filters) { Exports::AuditLog.new(filters).conditions }
      expect(words.(action: "host.edited", target: "we", from: "2026-12-01", to: "2026-12-28")).to eq([ "Action: Host edited", "Target: we", "1 to 28 Dec 2026" ])
      expect(words.(host_id: host.id, hide_sign_ins: "1", actor: "ann")).to eq([ "Actor: Ann", "Host: Web", "Sign-ins hidden" ])
      expect(words.(host_id: 987_654, actor_type: "system")).to eq([ "Actor: System", "Host: no such host (987654)" ])
      expect { export!("audit_log", { "from" => "yesterday" }) }.to raise_error(ActiveRecord::RecordNotFound)
    end
  end
end
