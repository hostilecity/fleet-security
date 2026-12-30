# What the alert rule form holds (ALERT-UI #548, mockup alert-rule.html), as typed: from its parameters, a rule, or one of
# the ready-made rules. Alerts::Setup checks it when it is saved.
class AlertRuleForm
  # The rules offered on the Alerts page. Each only fills in the form: nothing is made until an operator saves it.
  Ready = Data.define(:name, :why, :kind, :severity)
  READY = {
    "checks" => Ready.new(name: "A check fails at critical severity", why: "On any host", kind: Alerts::CIS_FAILED, severity: "critical"),
    "rollouts" => Ready.new(name: "An update rollout stops", why: "A new agent version is held back", kind: Alerts::ROLLOUT_HALTED, severity: "low"),
    "jobs" => Ready.new(name: "A background job fails", why: "An import or a cleanup did not finish", kind: Alerts::JOB_FAILED, severity: "low")
  }.freeze

  attr_reader :name, :kinds, :tags, :severity, :destination_id, :digest_hour, :time_zone

  # The ready-made rules whose alert no rule on every host sends yet, paused or not.
  def self.offers(rules)
    taken = rules.select { |rule| rule.tags.empty? }.flat_map(&:kinds)
    READY.reject { |_, ready| taken.include?(ready.kind) }
  end

  def self.of(rule) = new(name: rule.name, kinds: rule.kinds, tags: rule.tags, severity: Alerts::SEVERITIES.key(rule.min_severity), destination_id: rule.alert_destination_id, digest_hour: rule.digest_hour, time_zone: rule.digest_time_zone)

  def self.ready(key)
    ready = READY[key] or return new
    new(name: ready.name, kinds: [ ready.kind ], severity: ready.severity)
  end

  # Only the fields the form has, each a string (kinds a list of them), and bounded.
  def self.from(params)
    text = ->(key, max) { params[key].is_a?(String) ? params[key].first(max) : "" }
    kinds = params[:kinds].is_a?(Array) ? params[:kinds].grep(String).first(Alerts::KINDS.size + 1) : []
    new(name: text.(:name, AlertDestination::NAME_MAX * 2), kinds:, tags: text.(:tags, 1_000).split(","), severity: text.(:min_severity, 16), destination_id: text.(:destination, 18).to_i,
        digest_hour: text.(:digest_hour, 4).presence, time_zone: text.(:time_zone, 64))
  end

  def initialize(name: "", kinds: [], tags: [], severity: "low", destination_id: nil, digest_hour: nil, time_zone: nil)
    @name, @kinds, @tags, @severity, @destination_id = name, kinds, tags, severity, destination_id
    @digest_hour, @time_zone = digest_hour, time_zone.presence || "UTC"
  end

  def destination = @destination ||= AlertDestination.find_by(id: destination_id)

  def attributes = { name:, kinds:, tags:, min_severity: severity, destination:, digest_hour:, time_zone: }
end
