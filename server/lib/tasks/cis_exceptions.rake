# Exceptions to CIS-aligned rules from a shell on the server (CIS-EXCEPTIONS #550, ADR 0044). The dashboard has the same under Exceptions.
# Audited with the system actor and shown as made from the command line. No second factor: these need a shell on the server.
namespace :cis_exceptions do
  desc "Except a rule on a host or a tag: RULE=key (HOST_ID=... | VM_HOSTNAME=... | TAG=...) UNTIL=YYYY-MM-DD REASON=\"...\""
  task record: :environment do
    rule = CisRule.find_by(key: ENV["RULE"].to_s) or abort "Set RULE to a rule's key; bin/rails rules:list shows them."
    target = if ENV["TAG"].present? && ENV.values_at("HOST_ID", "VM_HOSTNAME").none?(&:present?) then { tag: ENV["TAG"] }
    elsif ENV["TAG"].blank? then { host_id: HostsTask.find_host.id }
    else abort "Set one of HOST_ID, VM_HOSTNAME and TAG."
    end
    outcome = CisExceptions.record!(rule:, actor: Audit::SYSTEM, params: { **target, **CisExceptionsTask.terms })
    puts CisExceptionsTask.saved(outcome, "Recorded")
    puts "No host in the fleet has this tag now." if target[:tag] && Host.in_fleet.tagged(target[:tag]).none?
  end

  desc "List the exceptions that have not ended, those that need a decision first: [ALL=1 for the ended ones too]"
  task list: :environment do
    scope = ENV["ALL"] == "1" ? CisException.all : CisException.listed
    exceptions = scope.includes(:cis_rule, :host, :created_by).sort_by { |exception| [ exception.due? ? 0 : 1, exception.id ] }
    puts "No exceptions." if exceptions.empty?
    hosts = CisExceptionHost.counts_by_exception(exceptions.map(&:id))
    exceptions.each { |exception| puts CisExceptionsTask.line(exception, hosts[exception.id]) }
  end

  desc "Change an exception's reason or last day: ID=... [UNTIL=YYYY-MM-DD] [REASON=\"...\"]"
  task change: :environment do
    exception = CisExceptionsTask.find!
    puts CisExceptionsTask.saved(CisExceptions.change!(exception, actor: Audit::SYSTEM, params: CisExceptionsTask.terms(exception)), "Changed")
  end

  desc "Replace an exception with a new one, for the rule's severity now (a suspended one, or one at its limit): ID=... UNTIL=YYYY-MM-DD [REASON=\"...\"]"
  task replace: :environment do
    exception = CisExceptionsTask.find!
    abort "Set UNTIL to the new last day." if ENV["UNTIL"].blank?
    puts CisExceptionsTask.saved(CisExceptions.replace!(exception, actor: Audit::SYSTEM, params: CisExceptionsTask.terms(exception)), "Replaced #{exception.id} with")
  end

  desc "End an exception now: ID=..."
  task end: :environment do
    puts CisExceptionsTask.saved(CisExceptions.end!(CisExceptionsTask.find!, actor: Audit::SYSTEM), "Ended")
  end
end

# Helpers for the tasks above.
module CisExceptionsTask
  module_function

  def find!
    id = ENV["ID"].to_s
    (CisException.find_by(id:) if id.match?(/\A[1-9]\d{0,17}\z/)) or abort "Set ID to an exception's id; bin/rails cis_exceptions:list shows them."
  end

  # REASON and UNTIL, each the exception's own when not given.
  def terms(exception = nil) = { reason: ENV["REASON"].presence || exception&.reason, expires_on: ENV["UNTIL"].presence || exception&.expires_on&.iso8601 }

  def saved(outcome, verb)
    abort "Nothing was saved. #{outcome.errors.values.join(' ')}" unless outcome.saved?

    exception = outcome.exception
    words = "#{verb} #{exception.id}: #{exception.cis_rule.key} on #{exception.target_words}, until #{exception.expires_on.iso8601}."
    return words unless exception.in_force?

    failing = CisExceptions.failing_hosts(exception.cis_rule, host_id: exception.host_id, tag: exception.tag).count
    "#{words} The check fails there on #{failing} #{'host'.pluralize(failing)} now; each still shows as failing, and is counted as excepted."
  end

  def line(exception, hosts)
    state = if !exception.current? then CisException::ENDINGS.fetch(exception.ended_why)
    elsif exception.lapsed? then "past its last day"
    elsif exception.suspended? then "SUSPENDED: severity rose from #{exception.severity} to #{exception.suspended_severity}"
    else "in force#{", ENDS SOON" if exception.due?}, #{hosts.nil? ? 'hosts being counted' : "#{hosts} #{'host'.pluralize(hosts)}"}"
    end
    [ exception.id, exception.cis_rule.key, exception.target_words, "until #{exception.expires_on.iso8601}", state,
      exception.created_by&.email || "command line", exception.reason ].join("  ")
  end
end
