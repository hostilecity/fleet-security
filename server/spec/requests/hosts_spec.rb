require "rails_helper"

# The fleet list and host detail pages (FR-1.5, P1-D02, P1-D03).
RSpec.describe "Hosts", :signed_in, type: :request do
  # Page notices, without the hidden live-update banner and the flash.
  def notice = page.at_css(".notice:not(.flash):not([data-live-status-target])")

  def row_names = fleet_names

  def words(node) = node.text.squish

  def query(link) = Rack::Utils.parse_query(URI(link["href"]).query)

  describe "GET /hosts (fleet list)" do
    it "shows the empty state when there are no hosts" do
      get "/hosts"
      expect(response).to have_http_status(:ok)
      expect(response.body).to include("No hosts in the fleet.")
      expect(page.css(".views .n").map(&:text)).to eq(%w[0 0 0 0])
    end

    context "with hosts" do
      let!(:media) { enrolled_host(name: "Media server", tags: %w[media]).first }
      let!(:pending) { create(:host, name: "Lab sandbox", tags: %w[lab]) }
      let!(:retired) { create(:host, :retired, name: "Retired box") }

      before do
        record_heartbeat(media)
        record_inventory(media)
      end

      it "lists each host with its figures and its agent, with retired hosts neither listed nor counted" do
        travel_to(media.reload.last_seen_at.ceil + 6.seconds) { get "/hosts" } # what it says is relative to the clock (#69)
        expect(page.css("thead th").map { |th| th.text.squish }.drop(1)).to eq([ "Host", "Exposure", "Work", "CIS checks", "Distribution", "Agent" ])
        expect(%w[name exposure work cis distribution agent].map { |column| fleet_cell(media, column) }).to eq(
          [ "Media server #{media.hostname}", "Not evaluated No package report yet", "Not known", "Not known No rules are defined", "Debian 13 Baseline not known", "Online 6 seconds ago" ]
        )
        expect(row_names).to eq([ "Lab sandbox", "Media server" ])
        expect(page.at_css("tr#row_host_#{media.id} .name")["href"]).to eq("/hosts/#{media.id}")
        expect(response.body).not_to include("Retired box")
        expect(words(page.at_css("#about_list"))).to include("Retired hosts are not listed or counted.")
        expect(page.css(".views nav a").map { |a| [ words(a), a["href"], a["aria-current"] ] }).to eq([ [ "All hosts2", "/hosts", "page" ], [ "Act first0", "/hosts?exposure=act_first", nil ],
                                                                                                       [ "Reboot waiting0", "/hosts?work=reboot", nil ], [ "Silent or not evaluated1", "/hosts?silent=or_not_evaluated", nil ] ])
      end

      it "marks a host whose agent is in recovery mode beside its status (#180)" do
        media.update_columns(agent_recovery_since: Time.current, agent_recovery_reason: "the agent kept failing")
        get "/hosts"
        expect(fleet_cell(media, "agent")).to end_with("Recovering")
        expect(page.at_css("tr#row_host_#{media.id} .c-agent .recovering")["title"]).to include("recovery mode")
        expect(page.css(".recovering").size).to eq(1)
      end

      it "marks unreported values as unavailable" do
        FleetLayout.update!(operator, columns: FleetLayout::COLUMNS.keys)
        get "/hosts"
        expect(FleetLayout::COLUMNS.keys.map { |column| fleet_cell(pending, column) }).to eq([ "Not tracked", "Not tracked", "Not tracked", "Not reported", "Pending enrollment", "lab", "Not reported", "Not tracked" ])
        expect(page.at_css("tr#row_host_#{pending.id} .c-tags a")["href"]).to eq("/hosts?tag=lab")
      end

      it "keeps search, filters, and sort in the URL and composes them" do
        get "/hosts", params: { q: "server", tag: "media", status: "online", sort: "status", dir: "desc" }
        expect(row_names).to eq([ "Media server" ])
        expect(page.at_css("#q")["value"]).to eq("server")
        expect(page.at_css("select[name=tag] option[selected]").text).to eq("media")
        expect(page.at_css("select[name=status] option[selected]")["value"]).to eq("online")
        expect(page.at_css("#sort option[selected]")).to have_attributes(text: "Agent state, descending")
        expect(page.at_css("th[aria-sort=descending]").text).to eq("Agent")
        expect(fleet_chips).to eq([ "Search: server", "Agent: Online", "Tag: media" ])
        expect(page.css("#chips a").map { |a| [ a["aria-label"], query(a) ] }).to eq([
          [ "Remove filter: Search: server", { "status" => "online", "tag" => "media", "sort" => "status", "dir" => "desc" } ],
          [ "Remove filter: Agent: Online", { "q" => "server", "tag" => "media", "sort" => "status", "dir" => "desc" } ],
          [ "Remove filter: Tag: media", { "q" => "server", "status" => "online", "sort" => "status", "dir" => "desc" } ]
        ])
        expect([ page.at_css("form.search")["role"], page.at_css("form#filters")["aria-label"] ]).to eq([ "search", "Filters" ]) # review of #637, S1
        # The search keeps the filters, and the filters the search.
        expect(page.css("form.search input[type=hidden]").to_h { |i| [ i["name"], i["value"] ] }).to eq("status" => "online", "tag" => "media", "sort" => "status", "dir" => "desc")
        expect(page.css("#filters input[type=hidden]").to_h { |i| [ i["name"], i["value"] ] }).to eq("q" => "server")
        name_link = page.at_css("th a[href*='sort=name']")["href"]
        expect(Rack::Utils.parse_query(URI(name_link).query)).to eq("q" => "server", "tag" => "media", "status" => "online", "sort" => "name", "dir" => "asc")
      end

      it "explains when nothing matches, with a way back" do # not "vm-99": factory hostnames are vm-N, so that matched once the sequence passed 99
        get "/hosts", params: { q: "no-such-host", tag: "media" }
        expect(page.at_css("#no_match strong").text).to eq("No hosts match.")
        expect(page.at_css(".empty a")["href"]).to eq("/hosts")
      end

      it "filters to the hosts without recovery mode, and says so when there is none (#232)" do
        get "/hosts"
        expect(page.css("select#health option").map { |o| [ o["value"], o.text ] }).to eq([ [ "", "Any" ], [ "restarts", "Restarted more than 3 times in 24 hours" ], [ "recovery", "Recovery mode not set up" ] ])
        [ { recovery: "missing" }, { health: "recovery" } ].each do |params| # the field's value, and the parameter of links from before
          get "/hosts", params: { **params, sort: "status" }
          expect(row_names).to eq([ "Media server" ]) # it does not report recovery mode
          expect(page.at_css("select#health option[selected]")["value"]).to eq("recovery")
          expect(fleet_chips).to eq([ "Recovery mode not set up" ])
          expect(query(page.at_css("th a[href*='sort=name']"))).to include("recovery" => "missing")
        end
        media.update_columns(agent_recovery_coverage: "set_up")
        get "/hosts", params: { recovery: "missing", tag: "media" }
        expect(page.at_css("#no_match strong").text).to eq("No hosts match.")
        # The filter alone, and every host covered: said as the good news it is (review of #235).
        get "/hosts", params: { recovery: "missing" }
        expect(words(page.at_css("#all_recovery_set_up"))).to eq("Every active host that has sent a heartbeat has recovery mode set up. Show all hosts")
        expect(page.at_css("#all_recovery_set_up a")["href"]).to eq("/hosts")
      end

      it "filters to the agents in a restart loop (#251), and keeps both agent filters when both are set" do
        get "/hosts", params: { restarts: "loop" }
        expect(words(page.at_css("#no_restart_loops"))).to eq("No agent restarted more than 3 times in 24 hours. Show all hosts")
        media.update_columns(agent_restarted_at: 1.hour.ago, agent_recent_restarts: [ 1.hour.ago ] * 4, agent_restart_loop_at: 1.hour.ago)
        [ { restarts: "loop" }, { health: "restarts" } ].each do |params|
          get "/hosts", params: { **params, sort: "status" }
          expect(row_names).to eq([ "Media server" ])
          expect(page.at_css("select#health option[selected]")["value"]).to eq("restarts")
          expect(query(page.at_css("th a[href*='sort=name']"))).to include("restarts" => "loop")
        end
        get "/hosts", params: { restarts: "loop", recovery: "missing" }
        expect(fleet_chips).to eq([ "Agent restarted more than 3 times in 24 hours", "Recovery mode not set up" ])
        expect(page.at_css("#filters input[name=recovery]")["value"]).to eq("missing") # the field shows one; the other is sent along
      end

      it "links to no other page when the fleet fits one, and says how many there are and which come last" do
        get "/hosts"
        expect(words(page.at_css("#fleet_pager"))).to eq("2 hosts. The 1 host not evaluated comes last.")
        expect(page.css("#fleet_pager a")).to be_empty
      end

      it "pages a large fleet by keyset, keeping the search, filters, and sort in every link (#193)" do
        stub_const("FleetList::PER_PAGE", 1)
        get "/hosts", params: { sort: "name", dir: "desc" }
        expect(row_names).to eq([ "Media server" ])
        expect(words(page.at_css("#fleet_pager"))).to eq("1 to 1 of 2 Next")
        expect(query(page.at_css("#fleet_pager a[rel=next]"))).to eq("sort" => "name", "dir" => "desc", "after" => media.id.to_s)
        get "/hosts", params: { sort: "name", dir: "desc", after: media.id }
        expect(row_names).to eq([ "Lab sandbox" ])
        expect(query(page.at_css("#fleet_pager a[rel=prev]"))).to eq("sort" => "name", "dir" => "desc", "before" => pending.id.to_s)
        expect(words(page.at_css("#fleet_pager"))).to eq("2 to 2 of 2 Previous")
        expect(page.css("thead a").map { |a| query(a).key?("after") }.uniq).to eq([ false ]) # a new sort starts at the first page
        get "/hosts", params: { dir: "desc" } # a link from when the list was by name
        expect(row_names).to eq([ "Media server" ])
        create(:host, name: "Lab too")
        get "/hosts", params: { q: "a", sort: "name", after: pending.id }
        expect(words(page.at_css("#fleet_pager"))).to eq("1 of 3 shown Previous Next") # a page in the middle does not know its place
        get "/hosts", params: { tag: "lab", after: pending.id }
        expect(words(page.at_css("#page_gone"))).to eq("No hosts are left on this page. The hosts it listed have changed or left these filters. Go to the first page")
        expect(query(page.at_css("#page_gone a"))).to eq("tag" => "lab")
      end
    end

    context "with compliance results" do
      let!(:rules) { compliance_rules(2).values.flatten }
      let!(:media) { enrolled_host(name: "Media server").first }
      let!(:web) { enrolled_host(name: "Web A").first }
      let!(:backup) { enrolled_host(name: "Backup target").first }
      let!(:dns) { enrolled_host(name: "DNS resolver").first }
      let!(:pending) { create(:host, name: "Lab sandbox") }

      def cells(host) = %w[cis exposure work].map { |column| fleet_cell(host, column) }

      before do
        failing = %w[high-0 medium-0 low-0]
        cis_results!(media, rules.to_h { |r| [ r, failing.include?(r.key) ? "fail" : "pass" ] })
        cis_results!(web, rules.to_h { |r| [ r, r.key == "critical-0" ? "fail" : "pass" ] })
        cis_results!(backup, rules.to_h { |r| [ r, "pass" ] })
        [ media, web, backup ].each { |h| host_config!(h) && package_set!(h) && vulns_evaluated!(h) }
        findings!(media, "high", rule: "N4")
        findings!(media, "medium", fixed: "2.0-1", rule: "F1")
        findings!(web, "critical", rule: "L2")
        findings!(web, "low", "low", rule: "I2")
        findings!(dns, "high", state: "resolved")
      end

      it "shows each host's checks, exposure and work; not evaluated and not tracked are words, never zero" do
        get "/hosts"
        expect(cells(media)).to eq([ "62.5% 3 failing", "Exposed, no fix 24 points, 1 needs attention Not checked against KEV, EPSS, or Debian's tracker", "1 item 1 update Not checked against Debian's tracker" ])
        expect(cells(web)).to eq([ "87.5% 1 failing", "Low 2 points Not checked against KEV, EPSS, or Debian's tracker", "Nothing to install Not checked against Debian's tracker" ])
        expect(page.at_css("tr#row_host_#{media.id} .tier.t3")).not_to be_nil
        expect(cells(backup)).to eq([ "100% None failing", "Minimal 0 points Not checked against KEV, EPSS, or Debian's tracker", "Nothing to install Not checked against Debian's tracker" ])
        expect(cells(dns)).to eq([ "Not known No config report yet", "Not evaluated Waiting for its first report", "Not known" ])
        expect(cells(pending)).to eq([ "Not tracked", "Not tracked", "Not tracked" ])
        # Apart in the text itself, for a screen reader and for compact rows (review of #637, N5).
        expect(page.at_css("tr#row_host_#{media.id} .c-work").text).to eq("1 item 1 update Not checked against Debian's tracker")
        # What qualifies a figure stays in the compact rows; the rest leaves them.
        expect(page.css("tr#row_host_#{media.id} .sub.keep:not(.moved)").map(&:text)).to eq([ "24 points, 1 needs attention", "Not checked against KEV, EPSS, or Debian's tracker", "Not checked against Debian's tracker" ])
      end

      it "says how many checks are excepted, which still count as failing, and how many are not readable" do
        HostComplianceSummary.where(host_id: media.id).update_all(cis_excepted_high: 1, cis_not_readable: 2)
        get "/hosts"
        expect(fleet_cell(media, "cis")).to end_with("3 failing, 1 excepted, 2 not readable")
      end

      it "sorts by pass rate and by open vulnerabilities, with hosts that are not evaluated or not tracked last" do
        get "/hosts", params: { sort: "cis" }
        expect(row_names).to eq([ "Media server", "Web A", "Backup target", "DNS resolver", "Lab sandbox" ])
        expect(page.at_css("th[aria-sort=ascending]").text).to eq("CIS checks")
        expect(page.at_css("caption").text).to eq("Hosts, CIS pass rate ascending")
        get "/hosts", params: { sort: "cis", dir: "desc" }
        expect(row_names).to eq([ "Backup target", "Web A", "Media server", "DNS resolver", "Lab sandbox" ])
        get "/hosts", params: { sort: "vulns", dir: "desc" }
        expect(row_names).to eq([ "Web A", "Media server", "Backup target", "DNS resolver", "Lab sandbox" ])
        expect(page.at_css("caption").text).to eq("Hosts, open vulnerabilities descending")
      end

      it "sorts by exposure (tier, then points) and by work, highest first only, with hosts not scored or not tracked last (VT-SCORES #262)" do
        get "/hosts", params: { sort: "exposure", dir: "asc" } # one direction only
        expect(row_names).to eq([ "Media server", "Web A", "Backup target", "DNS resolver", "Lab sandbox" ])
        expect(page.at_css("th[aria-sort=descending]").text).to eq("Exposure")
        expect(page.at_css("caption").text).to eq("Hosts, highest exposure first: by tier, then points")
        expect(query(page.at_css("th a[href*='sort=exposure']"))).to eq("sort" => "exposure")
        get "/hosts" # and it is the order without a choice
        expect(row_names.first(3)).to eq([ "Media server", "Web A", "Backup target" ])
        get "/hosts", params: { sort: "work" }
        expect(row_names).to eq([ "Media server", "Backup target", "Web A", "DNS resolver", "Lab sandbox" ])
        expect(page.at_css("caption").text).to eq("Hosts, most work first")
      end

      it "filters by exposure, findings and work, each a field, together or from the one parameter of links from before (#262, #335)" do
        findings!(web, "low", rule: "F1", kev: true)
        get "/hosts"
        values = ->(id) { page.css("select##{id} option").to_h { |o| [ o["value"], o.text ] } }
        expect(values.("exposure")).to eq("" => "Any", "act_first" => "Known exploited, or exposed with no fix", "known_exploited" => "Known exploited", "exposed_no_fix" => "Exposed, no fix", "fixes_waiting" => "Fixes waiting",
                                          "low_exposure" => "Low", "minimal_exposure" => "Minimal", "no_exposure" => "Not evaluated or not triaged yet", "not_evaluated" => "Not evaluated")
        expect(values.("findings")).to eq("" => "Any", "fix" => "Fix available", "attention" => "Needs attention", "low_risk" => "Low risk", "ignorable" => "Ignorable", "critical" => "Critical severity",
                                          "high" => "High severity", "medium" => "Medium severity", "low" => "Low severity", "unknown" => "Unknown severity")
        expect(values.("work")).to eq("" => "Any", "nothing_to_install" => "Nothing to install", "reboot" => "Reboot waiting", "new_kernel" => "New kernel waiting")
        { "act_first" => [ "Media server", "Web A" ], "known_exploited" => [ "Web A" ], "attention" => [ "Media server" ], "fix" => [ "Media server", "Web A" ], "low_risk" => [ "Web A" ], "ignorable" => [ "Web A" ],
          "critical" => [ "Web A" ], "high" => [ "Media server" ], "medium" => [ "Media server" ], "low" => [ "Web A" ],
          "nothing_to_install" => [ "Backup target" ], "not_evaluated" => [ "DNS resolver" ] }.each do |filter, names|
          field = { "exposure" => FleetList::EXPOSURE_FILTERS, "findings" => FleetList::FINDINGS_FILTERS, "work" => FleetList::WORK_FILTERS }.find { |_, all| all.key?(filter) }.first
          [ { vulns: filter }, { field => filter } ].each do |params|
            get "/hosts", params: { **params, sort: "name" }
            expect(row_names).to eq(names), filter
            expect(page.at_css("select##{field} option[selected]")["value"]).to eq(filter)
            expect(query(page.at_css("th a[href*='sort=exposure']"))).to eq(field => filter, "sort" => "exposure")
          end
        end
        get "/hosts", params: { exposure: "known_exploited", findings: "low", work: "reboot" }
        expect(page.at_css("#no_match")).to be_present
        expect(fleet_chips).to eq([ "Exposure: Known exploited", "Findings: Low severity", "Reboot waiting" ])
      end

      # #335: a bucket or a severity reads the summaries' counts, kept findings of a host not evaluated now included, as the
      # Risk page counts them, and says that a host not evaluated now may have findings the list does not show.
      it "lists a host not evaluated now for its kept findings in a bucket or severity filter, and says so" do
        mirror = enrolled_host(name: "Git mirror").first
        package_set!(mirror)
        vulns_evaluated!(mirror, state: "not_evaluated", reason: "unreadable_packages")
        findings!(mirror, "high", rule: "N4")
        findings!(mirror, "low", fixed: "2.0-1", rule: "F1") # kept, in Fix available, though the host is not scored (owner item 1)
        # A revoked host is listed by the fleet list, and its summary keeps counts, but only active hosts are counted on Risk
        # and matched by a bucket or severity (review of #336, S1 b).
        old = enrolled_host(name: "Old proxy").first
        package_set!(old) && vulns_evaluated!(old)
        Advisory::SEVERITIES.each { |severity| findings!(old, severity, rule: "F1") }
        findings!(old, "high", rule: "N4")
        findings!(old, "low", rule: "L2")
        findings!(old, "low", rule: "I2")
        old.revoke!(actor: Audit::SYSTEM)
        get "/hosts"
        expect(row_names).to include("Old proxy")
        get "/hosts", params: { vulns: "attention" }
        expect(row_names).to contain_exactly("Git mirror", "Media server")
        note = page.at_css("#vulns_filter_note")
        expect(words(note)).to eq("2 hosts are not evaluated now and may have findings this list does not show. Show them")
        expect(query(note.at_css("a"))).to eq("exposure" => "not_evaluated")
        get "/hosts", params: { vulns: "high", tag: "x", q: "zzz", sort: "cis" } # the count is the fleet's, so the link drops the search and tag (review of #336, N1)
        expect(query(page.at_css("#vulns_filter_note a"))).to eq("exposure" => "not_evaluated")
        get "/hosts", params: { vulns: "high" }
        expect(row_names).to contain_exactly("Git mirror", "Media server")
        get "/hosts", params: { vulns: "fix" } # the kept Fix available finding lists the host not scored (review of #336, S1 a)
        expect(row_names).to contain_exactly("Git mirror", "Media server")
        (FleetList::BUCKET_FILTERS.keys + FleetList::SEVERITY_FILTERS.keys).each do |filter|
          get "/hosts", params: { vulns: filter }
          expect(row_names).not_to include("Old proxy"), filter
        end
        %w[known_exploited nothing_to_install not_evaluated].each do |filter| # scored or not evaluated: nothing kept to explain
          get "/hosts", params: { vulns: filter }
          expect(page.at_css("#vulns_filter_note")).to be_nil, filter
        end
        HostVulnerabilityEvaluation.where(host_id: mirror.id).delete_all
        [ dns, mirror ].each { |host| vulns_evaluated!(host) }
        get "/hosts", params: { vulns: "high" }
        expect(page.at_css("#vulns_filter_note")).to be_nil # every active host evaluated
      end

      it "reads the filters from the summaries alone, never the findings (ADR 0026, #335)" do
        sql = []
        collect = ->(*, payload) { sql << payload[:sql] }
        ActiveSupport::Notifications.subscribed(collect, "sql.active_record") do
          FleetList::VULN_FILTERS.each_key { |vulns| FleetList.new(vulns:).then { |list| list.hosts.to_a && list.total } }
        end
        expect(sql.grep(/vulnerability_findings/)).to be_empty
      end
    end

    it "escapes operator- and agent-supplied text (P1-S12)" do
      host, = enrolled_host(name: HOSTILE, tags: %w[web])
      record_inventory(host, os: { "id" => "debian", "version_id" => "13", "pretty_name" => HOSTILE })
      get "/hosts", params: { q: HOSTILE }
      expect(page.css("script:not([type])").map(&:text).grep(/alert/)).to eq([])
      expect(page.css("img[onerror]")).to be_empty
      expect(response.body.scan(%(&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;)).size).to be >= 2
    end

    it "opts into morphing page refreshes and keeps the live subscription across them (P1-D05)" do
      get "/hosts"
      expect(page.at_css('meta[name="turbo-refresh-method"]')["content"]).to eq("morph")
      expect(page.at_css('meta[name="turbo-refresh-scroll"]')["content"]).to eq("preserve")
      source = page.at_css("turbo-cable-stream-source")
      expect(source["id"]).to eq("fleet_stream")
      expect(source["data-turbo-permanent"]).to eq("true")
    end

    it "runs a fixed number of queries whatever the fleet size, and renders 50 hosts in under 2 seconds" do
      stub_const("FleetList::PER_PAGE", 50) # twice the page, for the requirement's 50 hosts (NFR-3)
      3.times { |i| enrolled_host(tags: [ "t#{i}" ]).first.then { |h| record_heartbeat(h) && record_inventory(h) } }
      get "/hosts" # warm up
      few = count_queries { get "/hosts" }
      47.times { |i| enrolled_host(tags: [ "t#{i % 7}", "lab" ]).first.then { |h| record_heartbeat(h) && record_inventory(h) } }
      many = count_queries { get "/hosts" }
      expect(many).to eq(few)
      25.times { |i| expect(SavedView.save_for(operator, page: "hosts", name: "View #{i}", query: "q=#{i}")).to be_persisted }
      expect(count_queries { get "/hosts" }).to eq(few) # nor how many views the operator has
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      get "/hosts"
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
      expect(row_names.size).to eq(50)
      expect(elapsed).to be < 2.0
    end
  end

  describe "GET /hosts/:id (host detail)" do
    let!(:enrolled) do
      host, token = Enrollment::RegisterHost.call({ name: "Media server", hostname: "vm-01.example.lan", tags: %w[media],
                                                    description: "Jellyfin and the download stack.", notes: "Line one\nLine two" },
                                                  actor: operator)
      Enrollment::Redeem.call(token:, machine_id: "0123456789abcdef0123456789abcdef", agent_version: "0.1.0", schema_version: 1)
      host.reload
    end
    let(:host) { enrolled }

    # A part of "About this host", or a section.
    def section(heading) = page.xpath("//details[summary/h3[normalize-space()='#{heading}']] | //section[.//h2[normalize-space()='#{heading}']]").first

    def facts(heading) = section(heading).css("dt").to_h { |dt| [ dt.text, dt.next_element.text.squish ] }

    it "shows the current inventory, disks, and network (FR-1.3)" do
      record_heartbeat(host)
      record_inventory(host)
      get "/hosts/#{host.id}"
      expect(response).to have_http_status(:ok)
      expect(page.at_css("h1").text).to eq("Media server")
      expect(page.at_css("#status_host_#{host.id} .lamp").text).to match(/\AOnline, .* ago\z/)
      expect(facts("System")).to include(
        "Hostname" => "vm-01.example.lan", "Operating system" => "Debian GNU/Linux 13 (trixie) (debian 13)",
        "Kernel" => "6.12.0-example-amd64", "Architecture" => "x86_64", "CPU model" => "Example Virtual CPU", "CPU cores" => "4",
        "Total memory" => "8 GiB", "Available memory" => "6 GiB", "Uptime" => "1 day", "Boot ID" => "00000000-0000-4000-8000-0000000000b1",
        "Machine ID" => "0123456789abcdef0123456789abcdef", "Agent" => "0.1.0"
      )
      disks = section("Disks").css("table").first.css("tbody tr").map { |tr| tr.css("td").map { |td| td.text.squish } }
      expect(disks).to eq([ [ "/", "ext4", "32 GiB", "20 GiB" ], [ "/srv/media files", "xfs", "1 TiB", "512 GiB" ] ])
      expect(page.at_css("#about").css(".meter span").map { |s| s["class"] }).to eq(%w[w-75 w-65 w-50]) # 62.5% rounds to the nearest 5% step
      network = section("Network").css("table").first.css("tbody tr").map { |tr| tr.css("td").map { |td| td.xpath(".//text()").map(&:text).join(" ").squish } }
      expect(network).to eq([ [ "ens18", "192.0.2.10/24 2001:db8::10/64", "Default route" ], [ "ens19", "198.51.100.10/24", "No" ] ])
      expect(response.body).not_to match(/style=/)
    end

    it "explains recovery mode, the agent's reason (escaped), and the next step (#180, ADR 0030)" do
      record_heartbeat(host)
      get "/hosts/#{host.id}"
      expect(page.at_css("#recovery_host_#{host.id}")).to be_nil
      expect(page.at_css(".recovering")).to be_nil
      since = Time.utc(2026, 11, 15, 9, 30)
      host.update_columns(agent_recovery_since: since, agent_recovery_retry_at: Time.utc(2026, 11, 15, 10, 30),
                          agent_recovery_reason: "a loop of the agent failed: <script>alert(1)</script>")
      get "/hosts/#{host.id}"
      expect(page.at_css("#status_host_#{host.id} .recovering").text).to eq("Recovering")
      notice = page.at_css("#recovery_host_#{host.id}")
      expect(notice.text.squish).to include(
        "The agent is in recovery mode.", "It kept failing on version 0.1.0", "Since 2026-11-15 09:30 UTC",
        "The agent says: a loop of the agent failed: <script>alert(1)</script>",
        "roll out a release newer than 0.1.0", "sudo systemctl start fleet-agent", "(next around 2026-11-15 10:30 UTC by the VM's clock)"
      )
      expect(notice.at_css("a")["href"]).to eq("/agents")
      expect(response.body).not_to include("<script>alert(1)</script>")
      expect(notice.css("script")).to be_empty

      # No retry time recorded: the hourly retry is still explained.
      host.update_columns(agent_recovery_retry_at: nil)
      get "/hosts/#{host.id}"
      expect(page.at_css("#recovery_host_#{host.id}").text.squish).to include("about once an hour.")

      # A host that is no longer active is not shown as recovering, whatever its last heartbeat said.
      host.revoke!(actor: operator)
      get "/hosts/#{host.id}"
      expect(page.at_css("#recovery_host_#{host.id}")).to be_nil
    end

    it "says whether recovery mode is set up, with the next step for each case (#232, review of #235)" do
      section = -> { page.at_css("#enrollment #recovery_coverage_host_#{host.id}") }
      get "/hosts/#{host.id}"
      expect(section.call).to be_nil # no heartbeat yet
      record_heartbeat(host)
      get "/hosts/#{host.id}"
      # An old agent: update it first; its own installer would only write its old units again.
      expect(words(section.call)).to include("This agent does not report whether recovery mode is set up.", "Agent version 0.1.0 is older",
                                             "stops until someone starts it on the VM", "update the agent from Agents",
                                             "the next update installs them", "sudo fleet-agent install --refresh-units")
      expect(words(section.call)).not_to match(/sudo fleet-agent install(?! --refresh-units)/)
      expect(section.call["role"]).to eq("status")
      expect(section.call.at_css("a")["href"]).to eq("/agents")
      # Not set up: refresh the units on the VM, and what to do about a local copy.
      host.update_columns(agent_recovery_coverage: "not_set_up")
      get "/hosts/#{host.id}"
      expect(words(section.call)).to start_with("Recovery mode is not set up on this host.")
      expect(words(section.call)).to include("run sudo fleet-agent install --refresh-units", "restarts nothing",
                                             "a local copy: move it away", "sudo systemctl edit fleet-agent")
      expect(words(section.call)).not_to match(/sudo fleet-agent install(?! --refresh-units)/)
      # Not checked: its own text and next step, not "not set up" (re-review of #235).
      host.update_columns(agent_recovery_coverage: "unchecked")
      get "/hosts/#{host.id}"
      expect(words(section.call)).to start_with("Recovery mode could not be checked on this host.")
      expect(words(section.call)).to include("systemctl show failed or did not answer in time", "cannot tell whether recovery mode", "The next heartbeat checks again.")
      expect(words(section.call)).not_to include("--refresh-units")
      host.update_columns(agent_recovery_coverage: "set_up")
      get "/hosts/#{host.id}"
      expect(words(section.call)).to start_with("Recovery mode is set up.")
      expect(section.call["class"]).to be_nil
      host.revoke!(actor: operator)
      get "/hosts/#{host.id}"
      expect(section.call).to be_nil
    end

    it "shows the agent's restarts and how it last stopped, and explains a restart loop (#251)" do
      section = -> { page.at_css("#enrollment #agent_process_host_#{host.id}") }
      get "/hosts/#{host.id}"
      expect(section.call).to be_nil # no heartbeat yet
      record_heartbeat(host)
      get "/hosts/#{host.id}"
      expect(words(section.call)).to eq("Agent version 0.1.0 does not report its restarts. Agent releases after 0.1.1 report them.")
      started = Time.utc(2026, 1, 1, 12)
      host.update_columns(agent_process_started_at: started, agent_restarts: nil)
      get "/hosts/#{host.id}"
      rows = -> { section.call.css("dt").to_h { |dt| [ dt.text, dt.next_element.text.squish ] } }
      expect(rows.call).to eq("Agent running since" => "2026-01-01 12:00 UTC (agent's clock)", "Restarts in the last 24 hours" => "0",
                              "Restarts by systemd" => "Not known (since it was last started by a person, an update, or a boot)",
                              "Last stop" => "Not recorded (the units on the VM are from before agent releases after 0.1.1 and have no stop hook; " \
                                             "a confirmed update writes the new ones. Or the agent stopped without systemd running the hook, as in a power loss or a hard reset.)")
      expect(page.at_css("#restart_loop_host_#{host.id}")).to be_nil
      restarts = [ 10.minutes.ago, 20.minutes.ago, 30.minutes.ago, 40.minutes.ago ]
      host.update_columns(agent_restarts: 4, agent_recent_restarts: restarts, agent_restarted_at: restarts.first,
                          agent_last_stop_result: "oom-kill", agent_last_stop_exit_code: "killed", agent_last_stop_exit_status: 9,
                          agent_last_stop_at: started - 10)
      get "/hosts/#{host.id}"
      notice = page.at_css("#restart_loop_host_#{host.id}")
      expect(notice["role"]).to eq("status")
      expect(words(notice)).to include("The agent restarted 4 times in the last 24 hours.", "looks online",
                                       "Killed at its memory limit (systemd: oom-kill, killed by signal 9 (SIGKILL))",
                                       "journalctl -u fleet-agent", "The agent was killed for using too much memory")
      expect(rows.call).to include("Restarts in the last 24 hours" => "4 (last #{restarts.first.utc.strftime('%Y-%m-%d %H:%M UTC')})",
                                   "Restarts by systemd" => "4 (since it was last started by a person, an update, or a boot)",
                                   "Last stop" => "Killed at its memory limit (systemd: oom-kill, killed by signal 9 (SIGKILL)) 2026-01-01 11:59 UTC")
      host.revoke!(actor: operator)
      get "/hosts/#{host.id}"
      expect(section.call).to be_nil
    end

    it "shows unreadable facts as not available with the agent's warning" do
      record_inventory(host, name: "unreadable-facts")
      get "/hosts/#{host.id}"
      expect(facts("System")["Machine ID"]).to eq("Not available/etc/machine-id: permission denied")
      expect(section("Disks").at_css("p.unavailable").text).to eq("Not available/proc/self/mounts: read timed out after 5s")
    end

    it "shows each unreadable part of the CPU and memory on its own, with its warning (review of #53)" do
      record_inventory(host, cpu_model: nil, memory_available_bytes: nil,
                             warnings: [ { "field" => "cpu_model", "message" => "/proc/cpuinfo: no model name" },
                                         { "field" => "memory_available_bytes", "message" => "/proc/meminfo: MemAvailable missing" } ])
      get "/hosts/#{host.id}"
      expect(facts("System")).to include("CPU model" => "Not available/proc/cpuinfo: no model name", "CPU cores" => "4",
                                            "Total memory" => "8 GiB", "Available memory" => "Not available/proc/meminfo: MemAvailable missing")

      record_inventory(host, memory_total_bytes: nil, warnings: [ { "field" => "memory_total_bytes", "message" => "/proc/meminfo: MemTotal missing" } ])
      get "/hosts/#{host.id}"
      expect(facts("System")).to include("Total memory" => "Not available/proc/meminfo: MemTotal missing", "Available memory" => "6 GiB")
      available = section("System").xpath(".//dt[.='Available memory']/following-sibling::dd[1]").first
      expect(available.css(".meter")).to be_empty # no meter without both values
    end

    it "shows notes as literal text with their line breaks, never as markup (review of #53)" do
      host.edit!({ notes: %(See <a href="https://example.com">the runbook</a> and <b>bold</b>\nSecond line <img src=x>) }, actor: operator)
      get "/hosts/#{host.id}"
      notes = section("Agent and enrollment").at_css("dd.notes")
      expect(notes.css("a, b, img")).to be_empty
      expect(notes.css("br").size).to eq(1)
      expect(notes.text.squish).to eq(%(See <a href="https://example.com">the runbook</a> and <b>bold</b> Second line <img src=x>))
    end

    it "highlights the fields that changed in each snapshot, newest first (P1-D03)" do
      travel_to(2.days.ago) { record_inventory(host) }
      travel_to(1.day.ago) { record_inventory(host, kernel_version: "6.13.0-example-amd64", boot_id: "00000000-0000-4000-8000-0000000000b2") }
      record_inventory(host, kernel_version: "6.13.0-example-amd64", boot_id: "00000000-0000-4000-8000-0000000000b2", machine_id: nil)
      get "/hosts/#{host.id}"
      rows = section("Inventory history").css("tbody tr")
      expect(rows.size).to eq(3)
      changes = rows.first(2).map { |tr| tr.css("li").map { |li| li.text.squish } }
      expect(changes[0]).to eq([ "Machine ID 0123456789abcdef0123456789abcdef Not available" ])
      expect(changes[1]).to eq([ "Kernel 6.12.0-example-amd64 6.13.0-example-amd64", "Boot ID 00000000-0000-4000-8000-0000000000b1 00000000-0000-4000-8000-0000000000b2 (rebooted)" ])
      expect(rows[1].at_css("li del").text).to eq("6.12.0-example-amd64")
      expect(rows[1].at_css("li ins").text).to eq("6.13.0-example-amd64")
      expect(rows.last.css("td").last.text.squish).to eq("First inventory")
    end

    it "shows status history: when the host went offline and returned" do
      start = Time.current.change(usec: 0)
      travel_to(start - 30.minutes) { record_heartbeat(host) }
      Liveness.evaluate!(now: start - 25.minutes)
      Liveness.evaluate!(now: start - 10.minutes)
      travel_to(start) { record_heartbeat(host) }
      get "/hosts/#{host.id}"
      expect(section("Status history").css(".lamp").map(&:text)).to eq(%w[Online Offline Stale Online])
    end

    it "shows enrollment, credential, and the host's audit entries with their actors" do
      record_inventory(host)
      get "/hosts/#{host.id}"
      credential = host.agent_credentials.sole
      expect(facts("Agent and enrollment")).to include("State" => "Active", "Credential" => "Active, key #{credential.key_id}",
                                             "Description" => "Jellyfin and the download stack.", "Notes" => "Line one Line two")
      expect(section("Agent and enrollment").at_css("dd.notes br")).to be_present
      entries = section("Audit entries").css("td").map { |td| td.text.squish.sub(/, \d{4}-.*/, "") }
      expect(entries).to eq([ "First inventory receivedBy the host", "EnrolledBy the host", "Enrollment token issuedBy Example Operator", "Host createdBy Example Operator" ])
    end

    it "shows the newest credential when two have the same creation time (#69)" do
      token = Enrollment::IssueToken.call(host:, actor: operator)
      Enrollment::Redeem.call(token:, machine_id: nil, agent_version: "0.1.0", schema_version: 1)
      host.agent_credentials.update_all(created_at: Time.utc(2026, 10, 14, 10)) # a tie, as under a frozen test clock
      get "/hosts/#{host.id}"
      expect(facts("Agent and enrollment")["Credential"]).to eq("Active, key #{host.agent_credentials.active.sole.key_id}")
    end

    it "shows a pending host's enrollment state and token expiry instead of liveness" do
      pending_host, = Enrollment::RegisterHost.call({ name: "Lab sandbox", hostname: "vm-06.example.lan" }, actor: Audit::SYSTEM)
      get "/hosts/#{pending_host.id}"
      expect(page.at_css(".host-head .lamp").text).to eq("Pending enrollment")
      expect(page.at_css(".host-head").text).not_to include("Last seen")
      expect(notice.at_css("strong").text).to eq("Pre-registered. Waiting for the installer to use its token.")
      expect(facts("Agent and enrollment")).to include("State" => "Pending", "Credential" => "Never issued", "Token" => /\AExpires \d{4}-/)
      expect(section("About this host").text).to include("No inventory yet.")
    end

    it "explains re-enrollment in progress, naming the credential still in use" do
      Enrollment::IssueToken.call(host:, actor: Audit::SYSTEM)
      get "/hosts/#{host.id}"
      expect(notice.at_css("strong").text).to eq("Re-enrollment in progress.")
      expect(notice.at_css("p").text).to include(host.agent_credentials.sole.key_id)
    end

    it "shows a revoked credential and a retired host" do
      host.revoke!(actor: Audit::SYSTEM)
      get "/hosts/#{host.id}"
      expect(page.at_css(".host-head .lamp").text).to eq("Credential revoked")
      expect(facts("Agent and enrollment")["Credential"]).to match(/\ARevoked \d{4}-.*, key /)
      host.retire!(actor: Audit::SYSTEM)
      get "/hosts/#{host.id}"
      expect(notice.at_css("strong").text).to eq("This host is retired.")
    end

    it "warns when the credential is used from another machine (FR-S.1)" do
      record_inventory(host, machine_id: "fedcba9876543210fedcba9876543210")
      get "/hosts/#{host.id}"
      warning = notice
      expect(warning.at_css("strong").text).to eq("This credential was used from another machine.")
      expect(warning.css("code").map(&:text)).to eq(%w[0123456789abcdef0123456789abcdef fedcba9876543210fedcba9876543210])
      expect(warning.at_css("p").text.squish).to end_with("If its agent config was copied to another VM, enroll that copy as a new host first. " \
                                                          "Then, or if you gave this VM a new machine ID, re-enroll this host to clear the warning.")
    end

    it "escapes hostile strings everywhere they appear (P1-D03)" do
      host.edit!({ name: HOSTILE, description: HOSTILE, notes: HOSTILE }, actor: operator)
      record_inventory(host, cpu_model: HOSTILE, kernel_version: HOSTILE,
                             disks: [ { "mount" => "/#{HOSTILE}", "filesystem" => HOSTILE, "size_bytes" => 10, "free_bytes" => 5 } ],
                             warnings: [ { "field" => "machine_id", "message" => HOSTILE } ], machine_id: nil)
      get "/hosts/#{host.id}"
      expect(page.css("script:not([type])").map(&:text).grep(/alert/)).to eq([])
      expect(page.css("img[onerror]")).to be_empty
      expect(page.at_css("h1").text).to eq(HOSTILE)
      expect(facts("System")["CPU model"]).to eq(HOSTILE)
    end

    it "answers an unknown host with 404" do
      get "/hosts/0"
      expect(response).to have_http_status(:not_found)
    end
  end
end
