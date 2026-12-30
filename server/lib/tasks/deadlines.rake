# How many days a finding with a fix may stay open, from a shell on the server (SLA-POLICY #551, ADR 0051,
# docs/operations/deadlines.md). Audited with the system actor. There is no default: nothing has a deadline until one is set.
# Rake files load before the app, so the descriptions name the terms as text; the service checks them.
namespace :deadlines do
  desc "Set how many days each finding with a fix may stay open; what is left out has no deadline: [KNOWN_EXPLOITED=days] [CRITICAL=days] [HIGH=days] [MEDIUM=days] [LOW=days] [TAGS=\"prod:critical=days,high=days;web:high=days\"]"
  task set: :environment do
    DeadlinesTask.refuse_mistakes!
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
    puts "Not known: #{totals.unknown}"
    totals.because.each { |reason, count| puts "  #{count} #{DeadlinesTask::BECAUSE.fetch(reason)}" if count.positive? }
    puts "#{totals.hosts_not_worked_out} of #{totals.hosts} hosts are still being worked out: run this again in a minute" if totals.hosts_not_worked_out.positive?
  end
end

# Helpers for the tasks above.
module DeadlinesTask
  # Why findings are not known, in the order of Deadlines::State::UNKNOWN.
  BECAUSE = {
    "not_worked_out" => "on a host that changed a moment ago", "host_not_evaluated" => "on a host that is not evaluated", "package_report_old" => "on a host without a recent package report",
    "advisory_data_stale" => "on old advisory data", "start_not_known" => "had their fix before this server recorded when: each is overdue once the last day it can be due has passed",
    "known_exploited_data_stale" => "would be due sooner if CISA lists them, and its list is old or missing"
  }.freeze

  module_function

  def names = [ *DeadlinePolicy::TERMS.map(&:upcase), "TAGS" ]

  # A name this task does not know: any NAME=value after the task's name, and before it one that looks like ours.
  def refuse_mistakes!(arguments = ARGV)
    given = arguments.filter_map { |argument| argument[/\A([A-Za-z_]+)=/, 1] } - names - %w[RAILS_ENV RAILS_LOG_LEVEL]
    near = DidYouMean::SpellChecker.new(dictionary: names - %w[LOW]) # LOG and FLOW are names of others
    given += ENV.keys.select { |name| !names.include?(name) && (ENV[name].match?(/\A\d+\z/) || name.start_with?("TAG")) && (near.correct(name.upcase).any? || name.upcase.chars.sort == %w[L O W]) }
    abort "Nothing was changed: #{given.first} is not one of #{names.join(', ')}." if given.any?
  end

  # { tag => { term => days } } from "prod:critical=7,high=14;web:high=20".
  def tag_days(text)
    text.split(";").map(&:strip).compact_blank.each_with_object({}) do |part, all|
      tag, own = part.split(":", 2).map(&:strip)
      abort "Nothing was changed: tag #{tag} is there twice." if all.key?(tag)
      pairs = own.to_s.split(",").map { |pair| pair.split("=", 2).map(&:strip).then { |term, days| [ term.to_s, days ] } }
      twice = pairs.map(&:first).tally.find { |_, times| times > 1 }&.first
      abort "Nothing was changed: tag #{tag} has #{twice} twice." if twice
      all[tag] = pairs.to_h
    end
  end

  def print(policy)
    words = ->(days) { days.sort_by { |term, _| DeadlinePolicy::TERMS.index(term) }.map { |term, count| "#{term.humanize(capitalize: false)} #{count} days" }.join(", ") }
    puts "Every host: #{policy.days.any? ? words.(policy.days) : 'no deadlines'}"
    without = DeadlinePolicy::TERMS - policy.days.keys
    puts "No deadline: #{without.map { |term| term.humanize(capitalize: false) }.join(', ')}" if without.any?
    policy.tag_days.sort.each { |tag, days| puts "Tagged #{tag}: #{words.(days)}" }
  end
end
