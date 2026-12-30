require "rails_helper"
require "rake"

# Deadlines from a shell on the server (SLA-POLICY #551, ADR 0051), audited as the system.
RSpec.describe "deadlines rake tasks" do
  before(:all) { Rails.application.load_tasks if Rake::Task.tasks.none? { |task| task.name == "deadlines:show" } }

  def run(task, **env)
    Rake::Task[task].reenable
    env = env.transform_keys(&:to_s)
    output, errors = StringIO.new, StringIO.new
    saved = env.keys.to_h { |key| [ key, ENV.fetch(key, nil) ] }
    env.each { |key, value| ENV[key] = value.to_s }
    $stdout, $stderr = output, errors
    Rake::Task[task].invoke
    [ output.string, errors.string, 0 ]
  rescue SystemExit => e
    [ output.string, errors.string, e.status ]
  ensure
    $stdout, $stderr = STDOUT, STDERR
    saved&.each { |key, value| ENV[key] = value }
  end

  it "sets, shows and turns off deadlines" do
    expect(run("deadlines:show").first).to eq("Deadlines are off. Set them with bin/rails deadlines:set.\n")
    set, = run("deadlines:set", KNOWN_EXPLOITED: 7, HIGH: 30, TAGS: "prod:high=14,low=60; web:high=20")
    expect(set).to include("Set.", "Every host: known exploited 7 days, high 30 days", "Tagged prod: high 14 days, low 60 days", "Tagged web: high 20 days")
    expect(run("deadlines:set", KNOWN_EXPLOITED: 7, HIGH: 30, TAGS: "web:high=20;prod:high=14,low=60").first).to include("Nothing was changed")
    expect(run("deadlines:show").first).to include("Overdue: 0 on 0 hosts, 0 of them known to be exploited", "Due later: 0", "Not known: 0\n", "No deadline: critical, medium, low")
    expect(run("deadlines:off").first).to eq("Deadlines are off.\n")
    expect(run("deadlines:off").first).to eq("Deadlines were already off.\n")
    expect(AuditEntry.where("action LIKE 'deadline_policy.%'").pluck(:actor_type).uniq).to eq([ "system" ])
  end

  it "says why findings are not known, with their count, and which hosts are not worked out yet" do
    host = enrolled_host.first
    findings!(host, *%w[high] * 3, rule: "F1")
    vulns_evaluated!(host)
    package_set!(host)
    HostVulnerabilityEvaluation.update_all(package_set_id: HostPackageSet.sole.package_set_id) # rubocop:disable Rails/SkipsModelValidations
    AdvisoryImport.create!(state: "succeeded", origin: "file", source: "test.zip", full: true, ecosystems: [ "Debian:13" ], started_at: Time.current, finished_at: Time.current)
    VulnerabilityFinding.limit(2).update_all(fix_since: nil) # rubocop:disable Rails/SkipsModelValidations
    run("deadlines:set", HIGH: 30)
    expect(run("deadlines:show").first).to include("Not known: 0\n", "1 of 1 hosts are still being worked out")
    Deadlines.work!
    expect(run("deadlines:show").first).to include("Due later: 1\nNot known: 2\n  2 had their fix before this server recorded when")
    expect(DeadlinesTask::BECAUSE.keys).to eq(Deadlines::State::UNKNOWN)
  end

  it "refuses a name it does not know, before and after the task's name, and a term given twice for a tag" do
    expect(run("deadlines:set", CRITICAL: 15, HGIH: 30)).to match([ "", /HGIH is not one of KNOWN_EXPLOITED, CRITICAL/, 1 ])
    expect(run("deadlines:set", CRITICAL: 15, LWO: 5)).to match([ "", /LWO is not one of/, 1 ])
    expect(run("deadlines:set", CRITICAL: 15, TAG: "prod:critical=3")).to match([ "", /TAG is not one of/, 1 ])
    expect { DeadlinesTask.refuse_mistakes!(%w[deadlines:set CRITICAL=15 URGENT=1]) }.to raise_error(SystemExit, /URGENT is not one of/).and output.to_stderr
    expect(DeadlinesTask.refuse_mistakes!(%w[deadlines:set CRITICAL=15 TAGS=prod:high=3 RAILS_ENV=test])).to be_nil
    expect(run("deadlines:set", CRITICAL: 15, LOG: 1, FLOW: 1).last).to eq(0)
    run("deadlines:off")
    expect(run("deadlines:set", CRITICAL: 15, TAGS: "prod:critical=5,critical=9")).to match([ "", /tag prod has critical twice/, 1 ])
    expect(DeadlinePolicy.current).to be_nil
  end

  it "says what is wrong, and changes nothing" do
    expect(run("deadlines:set")).to match([ "", /Nothing was changed: give the days for at least one of/, 1 ])
    expect(run("deadlines:set", HIGH: "soon")).to match([ "", /high needs a whole number of days/, 1 ])
    expect(run("deadlines:set", HIGH: 30, TAGS: "prod:high=40")).to match([ "", /tag prod: high must be shorter/, 1 ])
    expect(run("deadlines:set", HIGH: 30, TAGS: "prod")).to match([ "", /tag prod has no days/, 1 ])
    expect(DeadlinePolicy.count).to eq(0)
  end
end
