require "rails_helper"
require "rake"

RSpec.describe "hosts rake tasks (P1-S05)" do
  before(:all) do
    Rails.application.load_tasks if Rake::Task.tasks.none? { |task| task.name == "hosts:create" }
  end

  def run(task, env)
    Rake::Task[task].reenable
    original = env.keys.to_h { |key| [ key, ENV[key] ] }
    env.each { |key, value| ENV[key] = value }
    output = StringIO.new
    $stdout = output
    Rake::Task[task].invoke
    output.string
  ensure
    $stdout = STDOUT
    original.each { |key, value| ENV[key] = value }
  end

  it "creates a pending host and prints a working token once" do
    out = run("hosts:create", "DISPLAY_NAME" => "Media", "VM_HOSTNAME" => "media.example.lan", "TAGS" => "media, lab")
    host = Host.find_by!(hostname: "media.example.lan")
    expect(host).to have_attributes(enrollment_state: "pending", tags: %w[media lab])
    token = out.lines.map(&:strip).find { |line| EnrollmentToken::FORMAT.match?(line) }
    expect(EnrollmentToken.lock_for_redemption(token)).to have_attributes(host_id: host.id)
    expect(AuditEntry.for_target(host).order(:id).pluck(:action)).to eq([ Audit::Actions::HOST_CREATED, Audit::Actions::HOST_ENROLLMENT_TOKEN_ISSUED ])
  end

  it "issues a re-enrollment token by hostname or id" do
    host, = enrolled_host(hostname: "web.example.lan")
    out = run("hosts:enroll_token", "VM_HOSTNAME" => "WEB.example.lan", "HOST_ID" => nil)
    expect(out).to include("is pending")
    expect(host.reload.enrollment_state).to eq("pending")
    run("hosts:enroll_token", "HOST_ID" => host.id.to_s, "VM_HOSTNAME" => nil)
    expect(host.enrollment_tokens.redeemable.count).to eq(1)
  end

  describe "hosts:set_context (#558)" do
    def set(env) = run("hosts:set_context", { "HOST_ID" => nil, "VM_HOSTNAME" => nil, "TAG" => nil }.merge(env))

    def expect_refusal(env, message)
      expect { expect { set(env) }.to output(/#{Regexp.escape(message)}/).to_stderr }.to raise_error(SystemExit)
    end

    it "sets one host, clears with not_set, and says what is not set, audited with the system actor" do
      host = create(:host, hostname: "gw.example.lan")
      expect(set("VM_HOSTNAME" => "gw.example.lan", "OWNER" => "Platform", "CRITICALITY" => "high", "INTERNET_EXPOSED" => "yes"))
        .to eq("Host #{host.id} (gw.example.lan): owner Platform, environment not set, criticality high, reachable from the internet yes.\n")
      expect(set("HOST_ID" => host.id.to_s, "OWNER" => "not_set", "INTERNET_EXPOSED" => "no")).to include("owner not set", "reachable from the internet no.")
      expect(host.reload).to have_attributes(owner: nil, criticality: "high", internet_exposed: false)
      expect(AuditEntry.for_target(host).where(action: Audit::Actions::HOST_EDITED).pluck(:actor_type)).to eq(%w[system system])
      expect(set("HOST_ID" => host.id.to_s, "CRITICALITY" => "high")).to include("had these values already")
    end

    it "sets every host with a tag" do
      hosts = Array.new(3) { create(:host, tags: %w[edge]) }
      hosts.first.set_context!({ environment: "production" }, actor: Audit::SYSTEM)
      expect(set("TAG" => "Edge", "ENVIRONMENT" => "Production")).to eq("3 hosts with the tag edge: 2 changed, 1 had these values already.\n")
      expect(hosts.map { |host| host.reload.environment }.uniq).to eq(%w[production])
    end

    it "explains what it cannot do, changing nothing" do
      host = create(:host, tags: %w[edge])
      retired = create(:host, :retired)
      expect_refusal({ "TAG" => "edge" }, "Set at least one of OWNER, ENVIRONMENT, CRITICALITY, and INTERNET_EXPOSED.")
      expect_refusal({ "TAG" => "edge", "OWNER" => "" }, "OWNER is empty. Use OWNER=not_set to clear it.")
      expect_refusal({ "TAG" => "edge", "OWNER" => "Web", "CRITICALITY" => "urgent" }, "Nothing was changed. Criticality must be one of low, normal, high, critical.")
      expect_refusal({ "TAG" => "edge", "INTERNET_EXPOSED" => "maybe" }, "INTERNET_EXPOSED must be yes, no or not_set.")
      expect_refusal({ "TAG" => "edge", "HOST_ID" => host.id.to_s, "OWNER" => "Web" }, "Set one of HOST_ID, VM_HOSTNAME and TAG.")
      expect_refusal({ "TAG" => "nowhere", "OWNER" => "Web" }, "No host in the fleet has the tag \"nowhere\".")
      expect_refusal({ "HOST_ID" => retired.id.to_s, "OWNER" => "Web" }, "The host is retired")
      expect([ host, retired ].map { |h| h.reload.owner }).to eq([ nil, nil ])
    end
  end

  describe "errors" do
    def expect_abort(task, env, message)
      expect { expect { run(task, env) }.to output(/#{Regexp.escape(message)}/).to_stderr }.to raise_error(SystemExit)
    end

    it "explains missing or invalid arguments" do
      expect_abort("hosts:create", { "DISPLAY_NAME" => nil, "VM_HOSTNAME" => "x.example.lan" }, "Missing DISPLAY_NAME")
      expect_abort("hosts:create", { "DISPLAY_NAME" => "X", "VM_HOSTNAME" => "not a hostname" }, "Host not created: Hostname is invalid")
      expect_abort("hosts:enroll_token", { "HOST_ID" => nil, "VM_HOSTNAME" => nil }, "Set HOST_ID=... or VM_HOSTNAME=...")
      expect_abort("hosts:enroll_token", { "HOST_ID" => "0", "VM_HOSTNAME" => nil }, "No host with id 0")
    end

    it "refuses to enroll a retired host" do
      host = create(:host, :retired)
      expect_abort("hosts:enroll_token", { "HOST_ID" => host.id.to_s, "VM_HOSTNAME" => nil }, "is retired and cannot be enrolled")
    end
  end
end
