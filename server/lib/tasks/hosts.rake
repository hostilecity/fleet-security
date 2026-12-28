# Operator tasks for hosts and enrollment before the dashboard exists (P1-S05). VM_HOSTNAME is used because
# shells set HOSTNAME to the local machine's name. Each prints the enrollment
# token once; it is not stored anywhere in plaintext. Changes are audited with the system actor.
namespace :hosts do
  desc "Create a pending host and print its enrollment token: DISPLAY_NAME=... VM_HOSTNAME=... [TAGS=web,lab] [DESCRIPTION=...]"
  task create: :environment do
    host, token = Enrollment::RegisterHost.call(
      { name: ENV.fetch("DISPLAY_NAME"), hostname: ENV.fetch("VM_HOSTNAME"), tags: ENV.fetch("TAGS", ""), description: ENV["DESCRIPTION"] },
      actor: Audit::SYSTEM
    )
    HostsTask.print_token(host, token)
  rescue KeyError => e
    abort "Missing #{e.key}. Usage: bin/rails hosts:create DISPLAY_NAME=... VM_HOSTNAME=... [TAGS=web,lab]"
  rescue ActiveRecord::RecordInvalid => e
    abort "Host not created: #{e.record.errors.full_messages.to_sentence}"
  end

  desc "Issue a new enrollment token for an existing host (re-enrollment): HOST_ID=... or VM_HOSTNAME=..."
  task enroll_token: :environment do
    host = HostsTask.find_host
    token = Enrollment::IssueToken.call(host:, actor: Audit::SYSTEM)
    HostsTask.print_token(host.reload, token)
  rescue Enrollment::IssueToken::HostRetired
    abort "Host #{host.id} is retired and cannot be enrolled."
  end

  # ASSET-CONTEXT (#558, FR-6.8), until the dashboard has its form.
  desc "Say what a host, or every host with a tag, is for: (HOST_ID=... | VM_HOSTNAME=... | TAG=...) and any of OWNER=... ENVIRONMENT=... CRITICALITY=low|normal|high|critical INTERNET_EXPOSED=yes|no, each not_set to clear it"
  task set_context: :environment do
    attributes = HostsTask.context_attributes
    AssetContext.check!(attributes)
    if ENV["TAG"].present?
      abort "Set one of HOST_ID, VM_HOSTNAME and TAG." if ENV.values_at("HOST_ID", "VM_HOSTNAME").any?(&:present?)
      outcome = AssetContext.set_for_tag!(ENV["TAG"], attributes, actor: Audit::SYSTEM)
      abort "No host in the fleet has the tag #{Host.normalize_tag(ENV['TAG']).inspect}. Nothing was changed." if outcome.hosts.zero?
      puts "#{outcome.hosts} #{'host'.pluralize(outcome.hosts)} with the tag #{Host.normalize_tag(ENV['TAG'])}: #{outcome.changed} changed, #{outcome.hosts - outcome.changed} had these values already."
    else
      host = HostsTask.find_host
      changed = host.set_context!(attributes, actor: Audit::SYSTEM)
      puts "Host #{host.id} (#{host.hostname})#{' had these values already' unless changed}: #{HostsTask.context_words(host)}."
    end
  rescue ActiveRecord::RecordInvalid => e
    abort "Nothing was changed. #{e.record.errors.full_messages.to_sentence}."
  rescue Host::Retired
    abort "The host is retired and is kept as it was. Nothing was changed."
  end
end

module HostsTask
  module_function

  def find_host
    if ENV["HOST_ID"].present?
      Host.find_by(id: ENV["HOST_ID"]) || abort("No host with id #{ENV['HOST_ID']}.")
    elsif ENV["VM_HOSTNAME"].present?
      hostname = ENV["VM_HOSTNAME"].strip.downcase
      hosts = Host.in_fleet.where(hostname:).to_a
      abort "No host in the fleet has hostname #{hostname}." if hosts.empty?
      abort "Several hosts have hostname #{hostname}; use HOST_ID (#{hosts.map(&:id).join(', ')})." if hosts.size > 1
      hosts.first
    else
      abort "Set HOST_ID=... or VM_HOSTNAME=..."
    end
  end

  CONTEXT_VARIABLES = { "OWNER" => "owner", "ENVIRONMENT" => "environment", "CRITICALITY" => "criticality", "INTERNET_EXPOSED" => "internet_exposed" }.freeze
  YES_OR_NO = { "yes" => true, "no" => false }.freeze

  # The context the variables give, nil for not_set. An empty variable is refused: it may be a shell variable that was
  # never filled in, and must not clear a value.
  def context_attributes
    given = CONTEXT_VARIABLES.select { |variable, _| ENV.key?(variable) }
    abort "Set at least one of #{CONTEXT_VARIABLES.keys.to_sentence}." if given.empty?
    given.to_h do |variable, attribute|
      value = ENV[variable].dup.force_encoding(Encoding::UTF_8)
      abort "#{variable} is not valid UTF-8." unless value.valid_encoding?
      value = value.strip
      abort "#{variable} is empty. Use #{variable}=not_set to clear it." if value.empty?
      next [ attribute, nil ] if value == AssetContext::NOT_SET
      next [ attribute, value ] unless attribute == "internet_exposed"

      [ attribute, YES_OR_NO.fetch(value.downcase) { abort "INTERNET_EXPOSED must be yes, no or not_set." } ]
    end
  end

  def context_words(host)
    exposed = { true => "yes", false => "no" }[host.internet_exposed]
    { "owner" => host.owner, "environment" => host.environment, "criticality" => host.criticality, "reachable from the internet" => exposed }
      .map { |name, value| "#{name} #{value || 'not set'}" }.join(", ")
  end

  def print_token(host, token)
    expires = host.enrollment_tokens.order(:id).last.expires_at
    puts "Host #{host.id} (#{host.hostname}) is #{host.enrollment_state}."
    puts "Enrollment token (shown once, expires #{expires.utc.iso8601}):"
    puts token
    puts "On the VM: sudo fleet-agent install --server https://<agent hostname> --token-stdin"
  end
end
