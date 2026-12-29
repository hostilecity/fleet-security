require "rails_helper"

# "Likely terminated" on the fleet list and the host page, and the confirmed bulk retire (#343, owner decision
# 2026-12-04; FR-1.1, FR-1.4, FR-1.5, FR-S.3, FR-S.4).
RSpec.describe "Likely terminated hosts", :signed_in, type: :request do
  def words(node) = node.text.squish

  def silent_host(name, ago)
    host = enrolled_host(name:, hostname: "#{name.parameterize}.example.lan").first
    travel_to(ago.ago) { record_heartbeat(host) }
    host
  end

  let!(:gone) { silent_host("Gone VM", 8.days) }
  let!(:also_gone) { silent_host("Also gone", 10.days) }
  let!(:outage) { silent_host("Short outage", 2.days) }
  let!(:online) { silent_host("Online VM", 0.seconds) }

  before { Liveness.evaluate! }

  describe "the fleet list" do
    it "flags the hosts, says how many among the silent ones, and offers the filter" do
      get "/hosts"
      expect(fleet_cell(gone, "agent")).to eq("Offline 8 days ago, likely terminated")
      expect(fleet_cell(outage, "agent")).to eq("Offline 2 days ago")
      expect(words(page.at_css("#about_list"))).to include("“Likely terminated” is a guess from silence: no heartbeat for over 7 days. A VM that is powered off or cut off from the network looks the same. Review them")
      expect(page.css("select#status option").map { |o| [ o.text, o["value"] ] }).to include([ "Likely terminated", "likely_terminated" ])
      get "/hosts", params: { silent: "or_not_evaluated" }
      expect(words(page.at_css("#group_silent"))).to eq("3 silent for over a day Shown as last known 2 likely terminated")
      expect(page.at_css("#likely_terminated_note")["href"]).to eq("/hosts?terminated=likely")
      expect(page.css("button[type=submit]").map(&:text)).not_to include(/Retire/) # retiring only under the filter
    end

    it "lists exactly the flagged hosts under the filter, each with a box, and explains the guess" do
      get "/hosts", params: { terminated: "likely" }
      expect(fleet_names).to eq([ "Also gone", "Gone VM" ])
      form = page.at_css("form#bulk_retire")
      expect([ form["action"], form["method"] ]).to eq([ "/hosts/retire-likely-terminated", "get" ])
      expect(form.css("input[name='host_ids[]']").map { |box| [ box["value"], box["aria-label"] ] })
        .to eq([ [ also_gone.id.to_s, "Select Also gone" ], [ gone.id.to_s, "Select Gone VM" ] ])
      expect(form.at_css("label[data-select-all-target='reveal']")["hidden"]).not_to be_nil
      expect(form.css(".bulk button").map { |button| [ button.text, button["formaction"] ] }).to eq([ [ "Retire selected hosts…", nil ], [ "Edit tags", "/hosts/tags" ] ])
      expect(words(page.at_css("#likely_terminated_explainer"))).to include("is a guess from silence", "looks the same", "cannot be undone", "uninstall its agent first")
      expect(fleet_chips).to eq([ "Agent: Likely terminated" ])
      get "/hosts", params: { status: "likely_terminated" } # the Agent field's value for it
      expect(fleet_names).to eq([ "Also gone", "Gone VM" ])
      expect(page.at_css("select#status option[selected]")["value"]).to eq("likely_terminated")
    end

    it "says when no host is flagged, and hides the filter and note while the flag is off" do
      [ gone, also_gone ].each { |host| record_heartbeat(host) }
      get "/hosts", params: { terminated: "likely" }
      expect(words(page.at_css("#no_likely_terminated"))).to start_with("No host has been offline for over 7 days.")
      get "/hosts", params: { terminated: "likely", tag: "nothing" }
      expect(words(page.at_css("#no_match"))).to start_with("No hosts match.")

      Setting.update_likely_terminated_days!(0, actor: Audit::SYSTEM)
      get "/hosts", params: { terminated: "likely" }
      expect(page.css("select#status option").pluck("value")).not_to include("likely_terminated")
      expect(fleet_names.size).to eq(4) # the parameter is ignored, and the page says so
      expect(words(page.at_css("#terminated_off"))).to include("Likely terminated is turned off in Settings")
    end
  end

  # Review of #345, S2 (owner decision 2026-12-04: warn only). Here 2 of the 4 active hosts are flagged: half.
  describe "the warning when half of the active hosts are flagged" do
    let(:warning) { "2 of 4 active hosts (50%) are flagged Likely terminated at once. When this many hosts go silent together, it usually means " \
                    "the server or the network could not be reached, not that the VMs were deleted." }

    it "is on the fleet list, its filter, and the confirmation page, and holds nothing back" do
      get "/hosts"
      expect(words(page.at_css("#likely_terminated_widespread"))).to eq("2 of 4 active hosts (50%) are flagged Likely terminated at once. That usually means the server or the network could not be reached, " \
                                                                        "not that the VMs are gone. Check both before you retire any.")
      get "/hosts", params: { terminated: "likely" }
      expect(words(page.at_css("#likely_terminated_widespread"))).to start_with(warning)
      expect(page.at_css("form#bulk_retire button[type=submit]")).to be_present
      get "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id, also_gone.id ] }
      expect(words(page.at_css(".confirm #likely_terminated_widespread"))).to start_with(warning)
      post "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id, also_gone.id ], confirm_count: "1" }
      expect(words(page.at_css(".confirm #likely_terminated_widespread"))).to start_with(warning)

      post "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id ], confirm_count: "1" } # no extra gate
      expect(gone.reload.enrollment_state).to eq("retired")
    end

    it "reads no more than the counts the fleet list already reads" do
      get "/hosts" # warm
      queries = count_queries { get "/hosts" }
      Setting.update_likely_terminated_days!(0, actor: Audit::SYSTEM)
      expect(count_queries { get "/hosts" }).to eq(queries) # the flag's count is one of those read together
    end

    it "is not shown below half, or while the flag is off" do
      silent_host("Another online VM", 0.seconds) # 2 of 5
      get "/hosts", params: { silent: "or_not_evaluated" }
      expect(page.at_css("#likely_terminated_note")).to be_present
      expect(page.at_css("#likely_terminated_widespread")).to be_nil
      get "/hosts", params: { terminated: "likely" }
      expect(page.at_css("#likely_terminated_widespread")).to be_nil
      get "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id ] }
      expect(page.at_css("#likely_terminated_widespread")).to be_nil

      Setting.update_likely_terminated_days!(0, actor: Audit::SYSTEM)
      get "/hosts"
      expect(page.at_css("#likely_terminated_widespread")).to be_nil
    end

    it "says is for a single flagged host" do
      [ also_gone, outage, online ].each { |host| host.retire!(actor: Audit::SYSTEM) }
      get "/hosts"
      expect(words(page.at_css("#likely_terminated_widespread"))).to start_with("1 of 1 active host (100%) is flagged Likely terminated at once.")
    end
  end

  describe "the host page" do
    it "flags the host with what it means and the next step" do
      get "/hosts/#{gone.id}"
      expect(words(page.at_css("#status_host_#{gone.id}"))).to match(/\bOffline, \d+ days/)
      notice = page.at_css("#likely_terminated_host_#{gone.id}")
      expect(words(notice)).to include("Likely terminated.", "more than 7 days", "This is a guess from silence")
      expect(page.css("#next li").map { |li| words(li) }).to match([ start_with("1 Find out whether this VM still exists").and(end_with("The mark clears with its next heartbeat.")), start_with("2 Retire it if it is gone") ])
      expect(page.at_css("#update_packages")).to be_nil
      expect(words(page.at_css("#retire_host"))).to eq("Retire host")
      expect(notice.css("a").pluck("href")).to eq([ "/hosts/#{gone.id}/retire", "/hosts?terminated=likely" ])

      get "/hosts/#{outage.id}"
      expect(page.at_css("#likely_terminated_host_#{outage.id}")).to be_nil
      expect(page.at_css(".terminated")).to be_nil
    end
  end

  describe "the confirmation page" do
    it "names every host and the count, leaves out a host no longer flagged, and changes nothing" do
      expect do
        get "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id, also_gone.id, outage.id, "x" ] }
      end.not_to change(AuditEntry, :count)
      expect(response).to have_http_status(:ok)
      expect(words(page.at_css("#page_title"))).to eq("Retire 2 hosts?")
      expect(page.css("#retire_names li strong").map(&:text)).to eq([ "Also gone", "Gone VM" ])
      expect(words(page.at_css(".confirm"))).to include("only a guess that its VM is gone", "one audit entry is written for each host", "cannot be undone")
      expect(words(page.at_css("#not_flagged"))).to eq("Not included, because it is no longer likely terminated: Short outage.")
      form = page.at_css(".confirm form")
      expect([ form["action"], form["method"] ]).to eq([ "/hosts/retire-likely-terminated", "post" ])
      expect(form.css("input[name='host_ids[]']").map { |input| input["value"].to_i }.sort).to eq([ gone.id, also_gone.id ].sort)
      expect(page.at_css("label[for=confirm_count]").text).to eq("Type the number of hosts, 2, to confirm")
      expect(page.at_css(".confirm a.btn")["href"]).to eq("/hosts?terminated=likely")
      expect([ gone, also_gone ].map { |host| host.reload.enrollment_state }).to eq(%w[active active])
    end

    it "sends the operator back when nothing, too much, or nothing flagged is selected" do
      get "/hosts/retire-likely-terminated"
      expect(response).to redirect_to("/hosts?terminated=likely")
      expect(flash[:alert]).to eq("Select at least one host to retire.")

      stub_const("LikelyTerminated::MAX_PER_REQUEST", 1)
      get "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id, also_gone.id ] }
      expect(flash[:alert]).to eq("Select at most 1 hosts at a time. Nothing was retired.")

      get "/hosts/retire-likely-terminated", params: { host_ids: [ outage.id ] }
      expect(response).to redirect_to("/hosts?terminated=likely")
      expect(flash[:alert]).to eq("None of the selected hosts is likely terminated now. Nothing was retired.")
    end

    it "is closed while the flag is off" do
      Setting.update_likely_terminated_days!(0, actor: Audit::SYSTEM)
      get "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id ] }
      expect(response).to redirect_to("/hosts")
      post "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id ], confirm_count: "1" }
      expect(response).to redirect_to("/hosts")
      expect(flash[:alert]).to eq("The Likely terminated flag is off. Turn it on in Settings to use it.")
      expect(gone.reload.enrollment_state).to eq("active")
    end
  end

  describe "retiring" do
    let(:operator) { Operator.sole }

    it "requires the count typed, then retires each host as the single Retire does" do
      post "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id, also_gone.id ], confirm_count: "1" }
      expect(response).to have_http_status(:unprocessable_content)
      expect(page.at_css("#confirm_count_error").text).to eq("Type 2 to retire these 2 hosts.")
      expect(page.at_css("#confirm_count")["aria-invalid"]).to eq("true")
      expect(gone.reload.enrollment_state).to eq("active")

      expect do
        post "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id, also_gone.id ], confirm_count: " 2 " }
      end.to change { AuditEntry.where(action: Audit::Actions::HOST_RETIRED).count }.by(2)
      expect(response).to redirect_to("/hosts?terminated=likely")
      expect(flash[:notice]).to eq("2 hosts retired: Gone VM and Also gone. Their credentials are revoked; their history and audit entries are kept.")
      [ gone, also_gone ].each do |host|
        expect(host.reload.enrollment_state).to eq("retired")
        expect(host.agent_credentials.active).to be_empty
        entry = AuditEntry.for_target(host).where(action: Audit::Actions::HOST_RETIRED).sole
        expect(entry).to have_attributes(actor_type: "operator", actor_id: operator.id)
        expect(entry.changeset).to include("enrollment_state" => %w[active retired], "revoked_key_id" => be_present)
      end
      expect(FleetList.new.hosts.map(&:name)).to eq([ "Online VM", "Short outage" ])
    end

    it "asks again for the hosts still flagged when one came back before the confirmation was typed" do
      record_heartbeat(gone)
      post "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id, also_gone.id ], confirm_count: "x" }
      expect(page.at_css("#confirm_count_error").text).to eq("Type 1 to retire this host.")
      expect(page.css("#retire_names li strong").map(&:text)).to eq([ "Also gone" ])
    end

    it "sends the operator back when every host came back before the confirmation was typed" do
      [ gone, also_gone ].each { |host| record_heartbeat(host) }
      post "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id, also_gone.id ], confirm_count: "x" }
      expect(response).to redirect_to("/hosts?terminated=likely")
    end

    it "leaves a host that came back after the confirmation, and names it" do
      record_heartbeat(gone)
      post "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id, also_gone.id ], confirm_count: "2" }
      expect(flash[:notice]).to eq("1 host retired: Also gone. Their credentials are revoked; their history and audit entries are kept. " \
                                   "1 host was left as it was, no longer likely terminated (back online, or already retired): Gone VM.")
      expect(gone.reload.enrollment_state).to eq("active")
    end

    it "alerts, naming at most five, when none was retired" do
      hosts = Array.new(6) { |i| enrolled_host(name: "Back #{i}", hostname: "back-#{i}.example.lan").first }
      post "/hosts/retire-likely-terminated", params: { host_ids: hosts.map(&:id), confirm_count: "6" }
      expect(flash[:notice].to_s).not_to include("retired")
      expect(flash[:alert]).to eq("6 hosts were left as they were, no longer likely terminated (back online, or already retired): " \
                                  "Back 0, Back 1, Back 2, Back 3, Back 4, and 1 more.")
    end

    it "says nothing was retired when no selected id is a host (review of #345, N1)" do
      post "/hosts/retire-likely-terminated", params: { host_ids: [ "999999999" ], confirm_count: "1" }
      expect(response).to redirect_to("/hosts?terminated=likely")
      expect(flash[:alert]).to eq("None of the selected hosts was retired.")
    end

    it "refuses a request without a CSRF token" do
      ActionController::Base.allow_forgery_protection = true
      post "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id ], confirm_count: "1" }
      expect(response).to have_http_status(:unprocessable_content)
      expect(gone.reload.enrollment_state).to eq("active")
    ensure
      ActionController::Base.allow_forgery_protection = false
    end

    it "changes nothing when cancelled" do
      get "/hosts/retire-likely-terminated", params: { host_ids: [ gone.id ] }
      cancel = page.at_css(".confirm a.btn")["href"]
      expect { get cancel }.not_to change(AuditEntry, :count)
      expect(gone.reload.enrollment_state).to eq("active")
      expect(gone.agent_credentials.active).to be_present
    end
  end
end
