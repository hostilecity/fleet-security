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
    expect(run("deadlines:show").first).to include("Overdue: 0 on 0 hosts, 0 of them known to be exploited", "Due later: 0", "Not known: 0, and 0 of 0 hosts")
    expect(run("deadlines:off").first).to eq("Deadlines are off.\n")
    expect(run("deadlines:off").first).to eq("Deadlines were already off.\n")
    expect(AuditEntry.where("action LIKE 'deadline_policy.%'").pluck(:actor_type).uniq).to eq([ "system" ])
  end

  it "says what is wrong, and changes nothing" do
    expect(run("deadlines:set")).to match([ "", /Nothing was changed: give the days for at least one of/, 1 ])
    expect(run("deadlines:set", HIGH: "soon")).to match([ "", /high needs a whole number of days/, 1 ])
    expect(run("deadlines:set", HIGH: 30, TAGS: "prod:high=40")).to match([ "", /tag prod: high must be shorter/, 1 ])
    expect(run("deadlines:set", HIGH: 30, TAGS: "prod")).to match([ "", /tag prod has no days/, 1 ])
    expect(DeadlinePolicy.count).to eq(0)
  end
end
