require "rails_helper"

# Tags on several hosts at once, from the fleet list's ticked rows (UX-FLEET #542, FR-1.1).
RSpec.describe "Editing tags on several hosts", :signed_in, type: :request do
  let!(:web) { enrolled_host(name: "Web", tags: %w[prod web]).first }
  let!(:db) { enrolled_host(name: "Database", tags: %w[db prod]).first }
  let!(:lab) { create(:host, name: "Lab") }

  def words(node) = node.text.squish
  def tags = [ web, db, lab ].map { |host| host.reload.tags }
  def retag(hosts = [ web, db, lab ], **params) = post("/hosts/tags", params: { host_ids: hosts.map(&:id), **params })

  it "shows the hosts and their tags, and changes nothing" do
    expect { get "/hosts/tags", params: { target: { host_ids: [ web.id, db.id, lab.id ] }, list: "tag=prod&sort=name" } }.not_to change(AuditEntry, :count)
    expect(page.at_css("h1").text).to eq("Edit tags on 3 hosts")
    expect(page.css("#edit_tags .checks label").map { |label| words(label) }).to eq([ "db on 1 of 3", "prod on 2 of 3", "web on 1 of 3" ])
    expect(page.css("#tag_hosts li").map { |li| words(li) }).to eq([ "Database db, prod", "Lab No tags", "Web prod, web" ])
    expect(page.at_css("#edit_tags a.btn")["href"]).to eq("/hosts?sort=name&tag=prod")
    expect(page.css("#edit_tags input[name='host_ids[]']").size).to eq(3)
  end

  it "adds and removes on each host, with its own audit entry, and leaves a host that has them so alone" do
    expect { retag(add: "Prod, new rack", remove: [ "web" ], list: "tag=prod") }.to change { AuditEntry.where(action: Audit::Actions::HOST_EDITED).count }.by(3)
    expect(tags).to eq([ %w[prod new-rack], %w[db prod new-rack], %w[prod new-rack] ])
    expect(AuditEntry.for_target(web).order(:id).last).to have_attributes(actor_id: operator.id, changeset: { "tags" => [ %w[prod web], %w[prod new-rack] ] })
    expect(response).to redirect_to("/hosts?tag=prod")
    expect(flash[:notice]).to eq("Tags changed on 3 hosts.")
    expect { retag(add: "db") }.to change(AuditEntry, :count).by(2)
    expect(flash[:notice]).to eq("Tags changed on 2 hosts; 1 already had them so.")
    expect { retag(add: "db") }.not_to change(AuditEntry, :count)
    expect(flash[:notice]).to eq("No tags changed: every host already had them so.")
  end

  it "changes no host when one of them cannot take a tag, or the form asks for nothing" do
    web.update!(tags: Array.new(Host::MAX_TAGS) { |i| "t#{i}" })
    before = tags
    { { add: "new" } => "Tags can have at most 20 entries, on Web. Nothing was changed.", { add: "ok, <b>" } => "<b> cannot be a tag: use 1 to 32 lowercase letters, digits, hyphens or underscores.",
      { add: "x", remove: [ "x" ] } => "x cannot be both added and removed.", { add: " , " } => "Type a tag to add, or choose one to remove." }.each do |params, reason|
      expect { retag(**params) }.not_to change(AuditEntry, :count)
      expect(response).to have_http_status(:unprocessable_content)
      expect(page.at_css("#add_tags_error").text).to eq(reason)
      expect(page.at_css("#add_tags")["value"]).to eq(params[:add])
    end
    expect(tags).to eq(before)
  end

  it "takes no retired host, no more than a page of them, and never none" do
    lab.retire!(actor: Audit::SYSTEM)
    retag([ lab ], add: "x")
    expect(flash[:alert]).to eq("Select at least one host.")
    get "/hosts/tags", params: { host_ids: [ "x", { "a" => "b" } ], target: "x" }
    expect(response).to redirect_to("/hosts")
    post "/hosts/tags", params: { host_ids: (1..26).to_a, add: "x" }
    expect(flash[:alert]).to eq("Select at most 25 hosts at a time. Nothing was changed.")
  end
end
