require "rails_helper"

# The fleet list's own views, row height, columns and selection (UX-FLEET #542, FR-6.2; approved mockups fleet.html and fleet-silent.html).
RSpec.describe "Fleet list views and layout", :signed_in, type: :request do
  def words(node) = node.text.squish
  def tabs = page.css(".views nav a").map { |a| [ a.xpath("text()").text.squish, a["href"], a["aria-current"] ].compact }
  def other_operator = Operator.create!(google_uid: "other", email: "other@example.com")

  let!(:web) { enrolled_host(name: "Web", hostname: "web.example.lan", tags: %w[web]).first }

  describe "saved views" do
    def save(name, query) = post("/hosts/views", params: { name:, query: })

    it "saves the filters, search and sort under a name, as a tab only this operator has" do
      get "/hosts", params: { status: "awaiting", tag: "web", sort: "name", after: web.id } # never the page
      form = page.at_css("#save_view form")
      expect(form.at_css("input[name=query]")["value"]).to eq("sort=name&status=awaiting&tag=web")
      save("  Web   hosts ", form.at_css("input[name=query]")["value"])
      expect(response).to redirect_to("/hosts?sort=name&status=awaiting&tag=web")
      follow_redirect!
      expect(tabs.last).to eq([ "Web hosts", "/hosts?sort=name&status=awaiting&tag=web&view=#{SavedView.sole.id}", "page" ])
      expect(page.css("#save_view")).to be_empty # it is a view already: rename or delete it
      expect(SavedView.sole).to have_attributes(operator_id: operator.id, page: "hosts", query: "sort=name&status=awaiting&tag=web")
      get "/hosts", params: { tag: "web", status: "awaiting", sort: "name" } # the same list, whatever the order
      expect(tabs.last.last).to eq("page")
      get "/hosts", params: { tag: "web" }
      expect(tabs.flatten).not_to include("page")

      SavedView.save_for(other_operator, page: "hosts", name: "Not mine", query: "tag=db")
      get "/hosts"
      expect(response.body).not_to include("Not mine")
    end

    it "renames and deletes it, and finds no other operator's" do
      view = SavedView.save_for(operator, page: "hosts", name: "Web hosts", query: "tag=web")
      get "/hosts", params: { tag: "web" }
      expect(page.at_css(".pop-body form[action='/hosts/views/#{view.id}'] input[name=name]")["value"]).to eq("Web hosts")
      patch "/hosts/views/#{view.id}", params: { name: "Front ends" }
      expect(response).to redirect_to("/hosts?tag=web&view=#{view.id}")
      expect(view.reload.name).to eq("Front ends")

      theirs = SavedView.save_for(other_operator, page: "hosts", name: "Theirs", query: "tag=db")
      patch "/hosts/views/#{theirs.id}", params: { name: "Mine now" }
      expect(response).to have_http_status(:not_found)
      delete "/hosts/views/#{theirs.id}"
      expect(response).to have_http_status(:not_found)
      expect(theirs.reload.name).to eq("Theirs")

      delete "/hosts/views/#{view.id}"
      expect(response).to redirect_to("/hosts")
      expect(SavedView.where(operator:)).to be_empty
    end

    it "refuses what is no view, with the reason, and keeps what was typed" do
      { [ "", "tag=web" ] => "Name can't be blank", [ "x" * 61, "tag=web" ] => "Name is too long (maximum is 60 characters)", [ "act FIRST", "tag=web" ] => "Name is taken by another view",
        [ "All", "" ] => "Filter, search or sort the list first: this is All hosts.", [ "Mine", "exposure=act_first" ] => "This list is already the view “Act first”.",
        [ "Mine", "vulns=reboot" ] => "This list is already the view “Reboot waiting”.",
        [ "Mine", "tag=web&url=https%3A%2F%2Fexample.com" ] => "A view keeps only the list's own filters and sort.", [ "Mine", "tag=web&after=3" ] => "A view keeps only the list's own filters and sort.",
        [ "Mine", "tag=web&tag=db" ] => "A view keeps only the list's own filters and sort.", [ "Mine", "tag=%zz" ] => "This list could not be read.", [ "Mine", "tag=%FF" ] => nil }.each do |(name, query), reason|
        save(name, query)
        expect(response).to have_http_status(:unprocessable_content), [ name, query ].inspect
        expect(page.css("#view_refused, #view_name_error").map { |node| words(node) }).to eq([ reason ]) if reason
        expect(page.at_css("h1").text).to eq("Save view")
      end
      expect(SavedView.count).to eq(0)
      save("Mine", "tag=web")
      save("MINE", "tag=db")
      expect(words(page.at_css("#view_name_error"))).to eq("Name is taken by another view")
      save("Again", "tag=web&status=") # what a form with empty fields sends
      expect(words(page.at_css("#view_refused"))).to eq("This list is already the view “Mine”.")
      patch "/hosts/views/#{SavedView.sole.id}", params: { name: "" }
      expect(response).to have_http_status(:unprocessable_content)
      expect(page.at_css("h1").text).to eq("Rename view")
    end

    # Review of #637, S4: a value stored by an earlier release, or a parameter, may stop being one.
    it "can still be renamed and deleted once the list no longer writes what it stored" do
      view = SavedView.save_for(operator, page: "hosts", name: "Old", query: "tag=web")
      view.update_columns(query: "distribution=ubuntu-24.04&foo=1&sort=name")
      get "/hosts"
      expect(tabs.map(&:last)).to eq([ "page", "/hosts?exposure=act_first", "/hosts?work=reboot", "/hosts?silent=or_not_evaluated", "/hosts?distribution=ubuntu-24.04&foo=1&sort=name&view=#{view.id}" ])
      get tabs.last.last
      expect(tabs.last.last).to eq("page")
      expect(tabs.first).to eq([ "All hosts", "/hosts" ])
      expect(page.css(".pop-body form[action='/hosts/views/#{view.id}']").size).to eq(2) # rename and delete
      patch "/hosts/layout", params: { density: "compact", query: page.at_css("#density input[name=query]")["value"] }
      expect(response).to redirect_to("/hosts?sort=name&view=#{view.id}")
      get "/hosts", params: { sort: "name", view: view.id, tag: "web" } # another list by now
      expect(tabs.flatten).not_to include("page")
      get "/hosts", params: { sort: "status", view: SavedView.save_for(other_operator, page: "hosts", name: "Theirs", query: "sort=status").id }
      expect(tabs.flatten).to include("page").and(not_include("Theirs"))
      delete "/hosts/views/#{view.id}"
      expect(operator.saved_views).to be_empty
    end

    # Review of #637, S5 and N1.
    it "refuses a name that does not show and a list too long to keep, and takes direction marks out of a name" do
      save("a\u0000b", "tag=web")
      expect(response).to have_http_status(:unprocessable_content)
      expect(response.body).to include("Name is invalid")
      { [ "\u200B\u2060", "tag=web" ] => "Name can't be blank", [ "\u3164", "tag=web" ] => "Name can't be blank",
        [ "Long", "tag=#{'x' * 2_000}" ] => "This list's filters are too long to keep." }.each do |(name, query), reason|
        save(name, query)
        expect(response).to have_http_status(:unprocessable_content), reason
        expect(page.css("#view_refused, #view_name_error").map { |node| words(node) }).to eq([ reason ])
      end
      save("\u202Edesaved\u2069 \u05D0", "tag=web")
      expect(SavedView.sole.name).to eq("desaved \u05D0")
    end

    it "keeps at most 50 for each operator" do
      stub_const("SavedView::MAX_PER_OPERATOR", 1)
      save("One", "tag=web")
      save("Two", "tag=db")
      expect(words(page.at_css("#view_refused"))).to eq("You have 1 views, the most there can be. Delete one first.")
      expect(SavedView.save_for(other_operator, page: "hosts", name: "Two", query: "tag=db")).to be_persisted
    end

    it "keeps a view of likely terminated hosts while that flag is off, and says what the list then shows" do
      save("Gone", "terminated=likely")
      Setting.update_likely_terminated_days!(0, actor: Audit::SYSTEM)
      get "/hosts", params: { terminated: "likely" }
      expect(tabs.last).to eq([ "Gone", "/hosts?terminated=likely&view=#{SavedView.sole.id}", "page" ])
      expect(page.at_css("#terminated_off")).to be_present
    end
  end

  describe "row height and columns" do
    it "are remembered for the operator, each on its own, and lead back to the same list" do
      get "/hosts"
      expect(page.at_css("#density input[checked]")["value"]).to eq("comfortable")
      expect(page.css("#columns input[type=checkbox][checked]").pluck("value")).to eq(%w[exposure work cis distribution agent])
      patch "/hosts/layout", params: { density: "compact", query: "tag=web&sort=name&after=#{web.id}" }
      expect(response).to redirect_to("/hosts?after=#{web.id}&sort=name&tag=web")
      patch "/hosts/layout", params: { density: "compact", query: "tag=%zz" } # no query at all: the whole list
      expect(response).to redirect_to("/hosts")
      patch "/hosts/layout", params: { columns: [ "", "tags", "exposure", "nonsense" ], query: "" }
      expect(response).to redirect_to("/hosts")
      get "/hosts"
      expect(page.at_css("#density input[checked]")["value"]).to eq("compact")
      expect(page.css("thead th").map { |th| words(th) }.drop(1)).to eq(%w[Host Exposure Tags])
      expect(FleetLayout.of(other_operator)).to have_attributes(density: "comfortable", columns: FleetLayout::DEFAULT_COLUMNS)

      patch "/hosts/layout", params: { columns: [ "" ], density: "tiny" } # none is a choice too, and no height is left as it is
      get "/hosts"
      expect(page.css("thead th").map { |th| words(th) }.drop(1)).to eq(%w[Host])
      expect(operator.reload.list_layouts).to eq("hosts" => { "density" => "comfortable", "columns" => [] })
    end

    # Review of #637, S2.
    it "move what qualifies a host under its name when the column that says it is not shown" do
      silent, noisy, outside = %w[Silent Noisy Outside].map { |name| enrolled_host(name:).first }
      travel_to(16.days.ago) { record_heartbeat(silent) }
      [ noisy, outside ].each { |host| record_heartbeat(host) }
      Liveness.evaluate!
      [ silent, noisy ].each { |host| package_set!(host) && vulns_evaluated!(host) && findings!(host, "high", rule: "N4") }
      HostPackageSet.where(host: silent).update_all(received_at: 16.days.ago)
      HostApplicability.create!(host: noisy, reboot_unknown_reason: "permission denied")
      noisy.update_columns(agent_recovery_since: Time.current)
      record_inventory(outside, os: { "id" => "ubuntu", "version_id" => "26.10" })
      under = ->(host) { fleet_cell(host, "name").delete_prefix("#{host.name} #{host.hostname}").strip }
      show = ->(*columns) { FleetLayout.update!(operator, columns:) && get("/hosts") }

      show.(*FleetLayout::DEFAULT_COLUMNS)
      expect([ silent, noisy, outside ].map(&under)).to eq([ "", "", "" ]) # each is in its own column
      show.("cis")
      expect(under.(silent)).to start_with("1 finding needed attention 16 days ago Not checked against KEV, EPSS, or Debian's tracker").and end_with("Baseline not known Silent for 16 days, likely terminated")
      expect(under.(noisy)).to start_with("1 finding needs attention Not checked against").and end_with("Reboot required: Not known Baseline not known Agent recovering")
      expect(under.(outside)).to start_with("Not evaluated: ").and end_with("Not in the fleet profile")
      show.(*(FleetLayout::DEFAULT_COLUMNS - %w[exposure]))
      expect(fleet_cell(noisy, "work")).to start_with("Not known Reboot required: Not known")
      expect(under.(noisy)).to start_with("1 finding needs attention").and(not_include("Reboot"))
      findings!(noisy, "low") # not triaged yet
      show.("cis")
      expect(under.(noisy)).to start_with("Not triaged yet")
      expect(under.(web)).to start_with("Not evaluated: waiting for its first report")
    end

    # Review of #637, S6: a narrow page drops the column though it is chosen, and shows this line there (stylesheet_spec.rb).
    it "have what a dropped column says ready under the host's name, and only while the column is chosen" do
      outside = enrolled_host(name: "Outside").first
      record_inventory(outside, os: { "id" => "ubuntu", "version_id" => "26.10" })
      get "/hosts"
      expect([ web, outside ].map { |host| fleet_moved(host) }).to eq([ { "cis" => "CIS checks not known", "distribution" => "Baseline not known" }, { "cis" => "CIS checks not known", "distribution" => "Not in the fleet profile" } ])
      expect([ web, outside ].map { |host| fleet_cell(host, "distribution") }).to eq([ "Not reported Baseline not known", "Ubuntu 26.10 Not in the fleet profile" ])
      FleetLayout.update!(operator, columns: %w[exposure])
      get "/hosts"
      expect(fleet_moved(web)).to eq({})
      expect(fleet_cell(web, "name")).to end_with("Baseline not known")
    end

    # Review of #637, Q1 (owner, 2026-12-29).
    it "have a line for a page with no room for the CIS checks, of a host that fails some or has no result" do
      failing, one, clean, unknown = %w[Failing One Clean Unknown].map { |name| enrolled_host(name:).first }
      define_cis_rules(cis_rule_hash(key: "root-login"), cis_rule_hash(key: "root-login-2"), cis_rule_hash(key: "empty-passwords", fact: "sshd.permitemptypasswords", condition: { "eq" => false }))
      { failing => [ "yes", false ], one => [ "no", true ], clean => [ "no", false ] }.each do |host, (root, empty)|
        record_inventory(host)
        record_config(host, { "sshd.permitrootlogin" => ok_fact(root), "sshd.permitemptypasswords" => ok_fact(empty) })
      end
      CisEvaluation.evaluate!([ failing, one, clean ].map(&:id))
      get "/hosts"
      expect([ failing, one, clean, unknown ].to_h { |host| [ host.name, fleet_moved(host)["cis"] ] }).to eq(
        "Failing" => "2 CIS checks failing", "One" => "1 CIS check failing", "Clean" => nil, "Unknown" => "CIS checks not known"
      )
      expect(fleet_cell(failing, "cis")).to end_with("2 failing") # the other of the two, where there is room
      travel_to(2.days.ago) { record_heartbeat(one) } # silent (review of #671, S1)
      Liveness.evaluate!
      get "/hosts"
      expect([ fleet_moved(one)["cis"], fleet_cell(one, "cis") ]).to match([ "1 CIS check failing when last evaluated", end_with("1 failing when last evaluated") ])
      record_config(failing, { "sshd.permitrootlogin" => ok_fact("no"), "sshd.permitemptypasswords" => ok_fact(false) })
      get "/hosts"
      expect(page.css("tr#row_host_#{failing.id} .c-name > .moved.for-cis").map(&:text)).to eq([ "2 CIS checks failing when last evaluated", "Latest config report not evaluated yet" ])
      FleetLayout.update!(operator, columns: %w[exposure]) # hidden by choice
      get "/hosts"
      expect(page.at_css("tr#row_host_#{failing.id}").text).not_to include("CIS checks")
    end

    # Review of #637, N7: the heading says the sort. Where there is none, this line does (stylesheet_spec.rb).
    it "say the list's sort where its heading is not shown" do
      line = ->(path) { get(path) && page.at_css("#sorted")&.then { |sorted| [ sorted.text, sorted["class"].split - %w[applied sorted] ] } }
      expect(line.("/hosts")).to be_nil
      expect(line.("/hosts?sort=cis")).to eq([ "Sorted by: Lowest CIS pass rate", %w[in-heading for-cis] ])
      expect(line.("/hosts?sort=cis&dir=desc")).to eq([ "Sorted by: CIS pass rate, descending", %w[in-heading for-cis] ])
      expect(line.("/hosts?sort=name")).to eq([ "Sorted by: Name", %w[in-heading for-name] ])
      expect(line.("/hosts?sort=last_seen")).to eq([ "Sorted by: Silent longest", [] ]) # no column's heading asks for it
      FleetLayout.update!(operator, columns: %w[exposure])
      expect(line.("/hosts?sort=distribution")).to eq([ "Sorted by: Distribution", [] ])
    end

    it "ignores what is stored and no longer a choice" do
      [ { "hosts" => "x" }, { "hosts" => { "density" => 3, "columns" => "exposure" } }, {} ].each do |stored|
        operator.update!(list_layouts: stored)
        get "/hosts"
        expect(response).to have_http_status(:ok)
        expect(FleetLayout.of(operator.reload)).to have_attributes(density: "comfortable", columns: FleetLayout::DEFAULT_COLUMNS)
      end
    end
  end

  describe "the silent hosts and those not evaluated" do
    def silent(name, ago) = enrolled_host(name:).first.tap { |host| travel_to(ago.ago) { record_heartbeat(host) } && scored!(host) }
    def scored!(host) = package_set!(host) && vulns_evaluated!(host)

    it "are one view in two groups, the silent first, across its pages" do
      two, six = silent("Two days", 2.days), silent("Six days", 6.days)
      online = silent("Online", 0.seconds)
      Liveness.evaluate!
      findings!(two, "high", rule: "N4")
      stub_const("FleetList::PER_PAGE", 2)
      get "/hosts", params: { silent: "or_not_evaluated" }
      expect(fleet_names).to eq([ "Two days", "Six days" ])
      expect(page.css(".group-row").map { |row| words(row) }).to eq([ "2 silent for over a day Shown as last known" ])
      expect(fleet_cell(two, "agent")).to eq("Offline 2 days ago")
      expect(fleet_chips).to eq([ "Silent for over a day, or not evaluated" ])
      get page.at_css("#fleet_pager a[rel=next]")["href"]
      expect(fleet_names).to eq([ "Web" ])
      expect(page.css(".group-row").map { |row| words(row) }).to eq([ "1 not evaluated Their exposure is not known, not zero" ])
      get page.at_css("#fleet_pager a[rel=prev]")["href"]
      expect(fleet_names).to eq([ "Two days", "Six days" ])
      get "/hosts", params: { silent: "or_not_evaluated", q: "six" } # the counts are the fleet's, so a narrower list has none
      expect(page.css(".group-row b").map(&:text)).to eq([ "Silent for over a day" ])
      get "/hosts", params: { silent: "day" }
      expect(fleet_names).to contain_exactly(two.name, six.name)
      expect(fleet_names).not_to include(online.name)
    end

    it "date a silent host's figures by the report they are from" do
      host = silent("Quiet", 2.days)
      Liveness.evaluate!
      HostPackageSet.where(host:).update_all(received_at: 3.days.ago)
      get "/hosts"
      expect(fleet_cell(host, "exposure")).to eq("Not known Last package report 3 days ago") # nothing found then is not nothing now
      findings!(host, "high", rule: "N4")
      get "/hosts"
      expect(fleet_cell(host, "exposure")).to start_with("Exposed, no fix 1 needed attention 3 days ago")
    end
  end

  describe "the selection" do
    before { enrol_second_factor(operator) }

    # Reports the update task as supported and enabled.
    def updatable!(host) = host.update_columns(task_capabilities_reported_at: Time.current, task_catalog_version: TaskCatalog.current.version, task_types_supported: [ "apply_package_updates" ], task_types_enabled: [ "apply_package_updates" ])

    it "marks the hosts that can take updates now, and leads to the task's own pages, which check again" do
      able, off, silent, recovering, outside = Array.new(5) { |i| enrolled_host(name: "Host #{i}").first }
      [ able, off, recovering, outside ].each { |host| record_heartbeat(host) }
      travel_to(2.days.ago) { record_heartbeat(silent) }
      [ able, silent, recovering, outside ].each { |host| updatable!(host) }
      recovering.update_columns(agent_recovery_since: Time.current)
      record_inventory(outside, os: { "id" => "ubuntu", "version_id" => "26.10" })
      Liveness.evaluate!
      get "/hosts"
      expect(page.css("tbody .pick input").to_h { |box| [ box["aria-label"].delete_prefix("Select "), box["data-updates"] ] })
        .to eq("Host 0" => "true", "Host 1" => "false", "Host 2" => "false", "Host 3" => "false", "Host 4" => "false", "Web" => "false")
      form = page.at_css("form#picks")
      expect([ form["method"], form["action"], form["data-select-all-limit-value"] ]).to eq([ "get", "/tasks/new/confirm", "25" ])
      expect(form.css(".bulk button").map { |b| [ b.text, b["formaction"], b["name"], b["value"] ] }).to eq([
        [ "Update all packages", nil, "type", "apply_package_updates" ], [ "Run another task", "/tasks/new", nil, nil ], [ "Edit tags", "/hosts/tags", "list", "" ]
      ])
      expect(page.css("tbody .pick input").pluck("name").uniq).to eq([ "target[host_ids][]" ])

      get "/tasks/new/confirm", params: { type: "apply_package_updates", target: { host_ids: [ able.id, off.id ] } }
      expect(words(page.at_css("h1"))).to end_with("on Host 0")
      expect(words(page.at_css("#confirm_excluded"))).to start_with("Host 1")
      get "/tasks/new", params: { target: { host_ids: [ able.id, off.id ] } }
      expect(page.css("main form input[name='target[host_ids][]']").pluck("value")).to eq([ able.id.to_s, off.id.to_s ])
    end

    it "takes no more hosts for a task than Settings allow" do
      TaskSettings.update_limits!({ "max_hosts_per_batch" => "4" }, actor: Audit::SYSTEM)
      get "/hosts"
      expect(page.at_css("form#picks")["data-select-all-limit-value"]).to eq("4")
    end
  end
end
