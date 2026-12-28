require "rails_helper"
require "rake"

# bin/rails cis_exceptions:* (CIS-EXCEPTIONS #550), how exceptions are kept until the dashboard has its pages.
RSpec.describe "cis_exceptions rake tasks" do
  before(:all) { Rails.application.load_tasks if Rake::Task.tasks.none? { |task| task.name == "cis_exceptions:record" } }

  before { allow(CisEvaluationJob).to receive(:perform_later) }

  let!(:rule) { define_cis_rules(cis_rule_hash(key: "nginx-not-in-use", severity: "low")).first }
  let!(:host) { enrolled_host(name: "vm-01", hostname: "vm-01.example.lan").first.tap { |h| h.edit!({ tags: %w[web] }, actor: Audit::SYSTEM) && cis_results!(h, rule => "fail") } }
  let(:last_day) { (Date.current + 90).iso8601 }

  def run(task, env = {})
    Rake::Task["cis_exceptions:#{task}"].reenable
    env.each { |key, value| ENV[key.to_s] = value.to_s }
    output = StringIO.new
    $stdout = output
    Rake::Task["cis_exceptions:#{task}"].invoke
    output.string
  ensure
    $stdout = STDOUT
    env.each_key { |key| ENV.delete(key.to_s) }
  end

  def refuses(task, message, env = {}) = expect { expect { run(task, env) }.to output(message).to_stderr }.to raise_error(SystemExit)

  it "records, lists, changes, replaces and ends an exception" do
    expect(run(:list)).to eq("No exceptions.\n")
    output = run(:record, RULE: rule.key, TAG: "web", UNTIL: last_day, REASON: "nginx is what these hosts are for.")
    id = CisException.sole.id
    expect(output).to eq("Recorded #{id}: nginx-not-in-use on hosts tagged web, until #{last_day}. The check fails there on 1 host now; each still shows as failing, and is counted as excepted.\n")
    expect(run(:list)).to eq("#{id}  nginx-not-in-use  hosts tagged web  until #{last_day}  in force, hosts being counted  command line  nginx is what these hosts are for.\n")
    CisExceptions::Recount.drain!
    soon = (Date.current + 2).iso8601
    expect(run(:change, ID: id, UNTIL: soon)).to include("Changed #{id}", "until #{soon}")
    expect(run(:list)).to include("in force, ENDS SOON, 1 host  ")
    expect(run(:replace, ID: id, UNTIL: last_day)).to include("Replaced #{id} with #{CisException.maximum(:id)}: ")
    expect(run(:end, ID: CisException.maximum(:id))).to eq("Ended #{CisException.maximum(:id)}: nginx-not-in-use on hosts tagged web, until #{last_day}.\n")
    expect(run(:list)).to eq("No exceptions.\n")
    expect(run(:list, ALL: 1).lines.size).to eq(2)
    expect(AuditEntry.where("action LIKE 'rule.exception%'").distinct.pluck(:actor_type)).to eq([ "system" ])
  end

  it "takes a host by its hostname, and says when no host has the tag" do
    expect(run(:record, RULE: rule.key, VM_HOSTNAME: "vm-01.example.lan", UNTIL: last_day, REASON: "Serves the office pages.")).to include("on vm-01, until")
    expect(run(:record, RULE: rule.key, TAG: "wbe", UNTIL: last_day, REASON: "Serves the office pages.")).to end_with("No host in the fleet has this tag now.\n")
  end

  it "stops with what is wrong and saves nothing" do
    refuses(:record, /Set RULE to a rule's key/, RULE: "none")
    refuses(:record, /Set one of HOST_ID, VM_HOSTNAME and TAG/, RULE: rule.key, TAG: "web", HOST_ID: host.id)
    refuses(:record, /Nothing was saved\. Say why .* Give the last day it applies/, RULE: rule.key, TAG: "web")
    refuses(:end, /Set ID to an exception's id/, ID: "1 OR 1=1")
    refuses(:replace, /Set ID/, {})
    expect(CisException.count).to eq(0)
  end
end
