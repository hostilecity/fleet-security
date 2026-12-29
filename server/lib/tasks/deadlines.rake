# How many days a finding with a fix may stay open, from a shell on the server (SLA-POLICY #551, ADR 0051,
# docs/operations/deadlines.md). Audited with the system actor. There is no default: nothing has a deadline until one is set.
# Rake files load before the app, so the descriptions name the terms as text; the service checks them.
namespace :deadlines do
  desc "Set how many days each finding with a fix may stay open; what is left out has no deadline: [KNOWN_EXPLOITED=days] [CRITICAL=days] [HIGH=days] [MEDIUM=days] [LOW=days] [TAGS=\"prod:critical=days,high=days;web:high=days\"]"
  task set: :environment do
    days = DeadlinePolicy::TERMS.filter_map { |term| [ term, ENV[term.upcase] ] if ENV[term.upcase].present? }.to_h
    policy = Deadlines.set_policy!(days:, tag_days: DeadlinesTask.tag_days(ENV.fetch("TAGS", "")), actor: Audit::SYSTEM)
    puts policy ? "Set. The server works out every host's deadlines now; bin/rails deadlines:show says when it is done." : "Nothing was changed: these are the deadlines already set."
    DeadlinesTask.print(policy || DeadlinePolicy.current)
  rescue Deadlines::Invalid => e
    abort "Nothing was changed: #{e.message}."
  end

  desc "Turn deadlines off: every deadline ends, and what was recorded is kept"
  task off: :environment do
    puts Deadlines.turn_off!(actor: Audit::SYSTEM) ? "Deadlines are off." : "Deadlines were already off."
  end

  desc "Show the days set, and how many findings are overdue"
  task show: :environment do
    policy = DeadlinePolicy.current or next puts("Deadlines are off. Set them with bin/rails deadlines:set.")
    DeadlinesTask.print(policy)
    totals = Deadlines::Totals.load(policy)
    puts "Overdue: #{totals.overdue} on #{totals.hosts_overdue} hosts, #{totals.overdue_known_exploited} of them known to be exploited"
    puts "Due later: #{totals.due}"
    puts "Not known: #{totals.unknown}, and #{totals.hosts_unknown} of #{totals.hosts} hosts have not been worked out or have no recent data"
  end
end

# Helpers for the tasks above.
module DeadlinesTask
  module_function

  # { tag => { term => days } } from "prod:critical=7,high=14;web:high=20".
  def tag_days(text)
    text.split(";").map(&:strip).compact_blank.each_with_object({}) do |part, all|
      tag, own = part.split(":", 2).map(&:strip)
      abort "Nothing was changed: tag #{tag} is there twice." if all.key?(tag)
      all[tag] = own.to_s.split(",").to_h { |pair| pair.split("=", 2).map(&:strip).then { |term, days| [ term.to_s, days ] } }
    end
  end

  def print(policy)
    words = ->(days) { days.sort_by { |term, _| DeadlinePolicy::TERMS.index(term) }.map { |term, count| "#{term.humanize(capitalize: false)} #{count} days" }.join(", ") }
    puts "Every host: #{policy.days.any? ? words.(policy.days) : 'no deadlines'}"
    policy.tag_days.sort.each { |tag, days| puts "Tagged #{tag}: #{words.(days)}" }
  end
end
