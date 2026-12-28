# What the exception form shows and sends (CIS-EXCEPTIONS #550; approved mockup exception-new.html): the check, a tag or one
# host, the reason and the last day. The host is typed as its name or hostname, since a list of the fleet does not fit in one;
# the hosts where the check fails are offered.
class CisExceptionForm
  TEXT_MAX = 4_000
  OFFERED = 200 # hosts offered while typing
  NAMED = 10    # hosts named beside the form

  Effect = Data.define(:count, :hosts)

  attr_reader :rule, :to, :tag, :host_text, :reason, :expires_on

  def initialize(params)
    @rule = CisRule.includes(:current_version).find_by(id: params[:rule]) if params[:rule].to_s.match?(/\A[1-9]\d{0,17}\z/)
    @rule = nil unless @rule&.current_version
    @given_host = Host.in_fleet.find_by(id: params[:host_id]) if params[:host_id].to_s.match?(/\A[1-9]\d{0,17}\z/)
    @to = params[:to].in?(%w[tag host]) ? params[:to] : (@given_host ? "host" : "tag")
    @tag = params[:tag].to_s.first(64).presence
    @host_text = params[:host]&.to_s&.first(300) || @given_host&.name
    @reason = params[:reason].to_s.first(TEXT_MAX)
    @expires_on = params[:expires_on].to_s.first(32)
  end

  def host_id = @given_host&.id

  # What CisExceptions.record! takes, or the problem with the host typed.
  def record_params
    return { tag:, reason:, expires_on: } if to == "tag"

    { host_id: host&.id, reason:, expires_on: }
  end

  def host_problem
    return unless to == "host" && host.nil?
    return "Type a host's name or hostname." if host_text.blank?

    matches.size > 1 ? "#{matches.size} hosts are called #{host_text}. Use the hostname, or start from the host's own page." : "No host in the fleet has this name or hostname."
  end

  # The one host meant: the page's own while its name is still typed, else the only one with this name or hostname.
  def host
    return @given_host if @given_host && [ @given_host.name, @given_host.hostname ].include?(host_text)

    matches.first if matches.one?
  end

  # The hosts on which the check fails now, among those chosen, or nil while nothing is chosen.
  def effect
    return unless rule && (to == "tag" ? tag : host)
    return if to == "tag" && !Host.normalize_tag(tag).match?(Host::TAG_FORMAT)

    hosts = CisExceptions.failing_hosts(rule, tag: (tag if to == "tag"), host_id: (host.id if to == "host"))
    Effect.new(count: hosts.count, hosts: hosts.order(:name, :id).limit(NAMED).to_a)
  end

  def failing = rule ? CisPlatformCounts.by_rule([ rule ]).fetch(rule.id).fetch("fail", 0) : nil

  # The names offered while typing.
  def offered = rule ? CisExceptions.failing_hosts(rule).order(:name, :id).limit(OFFERED).pluck(:name, :hostname) : []

  private

  def matches
    @matches ||= host_text.blank? ? [] : Host.in_fleet.where("lower(name) = :text OR hostname = :hostname", text: host_text.strip.downcase, hostname: Host.normalize_hostname(host_text)).limit(20).to_a
  end
end
