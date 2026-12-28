# What a host is for, as operators say (ASSET-CONTEXT #558, FR-6.8): its owner, environment, criticality, and whether it is
# reachable from the internet. Included in Host, which has the four columns. nil is not set. It is never read as low, or as
# not reachable: every place that shows or filters a value says "not set" apart.
#
# Set through Host.register! and Host#set_context!, or .set_for_tag!, so each change is audited; the database's checks
# (20261229005582) hold the same rules. Lists filter by the copies in host_compliance_summaries (ADR 0026), .filter. Nothing
# here changes a score (RISK-CONTEXT).
module AssetContext
  extend ActiveSupport::Concern

  ATTRIBUTES = %w[owner environment criticality internet_exposed].freeze
  CRITICALITIES = %w[low normal high critical].freeze
  OWNER_MAX = 100
  # Asks a filter for the hosts with no value. No owner or environment can be called this, in any spelling.
  NOT_SET = "not_set".freeze
  RESERVED = /\Anot[ _-]set\z/i

  # What would make an owner look blank, or like another or "not set": control and format characters (zero-width, bidi), and
  # those that show as nothing.
  INVISIBLE = /[\p{Cc}\p{Cf}\p{Co}\p{Default_Ignorable_Code_Point}\u2800]/

  included do
    validates :owner, length: { maximum: OWNER_MAX }, format: { without: INVISIBLE, message: "cannot have control or invisible characters" }, allow_nil: true
    validates :environment, format: { with: Host::TAG_FORMAT, message: "is invalid (use 1-32 lowercase letters, digits, - or _)" }, allow_nil: true
    validates :criticality, inclusion: { in: CRITICALITIES, message: "must be one of #{CRITICALITIES.join(', ')}" }, allow_nil: true
    validates :owner, :environment, format: { without: RESERVED, message: "cannot be \"not set\": leave it empty instead" }, allow_nil: true
  end

  class_methods do
    # As tags are stored, so "Production" and "production" are one environment.
    def normalize_environment(value) = normalize_tag(value).presence
  end

  # What .set_for_tag! did: how many hosts in the fleet have the tag, and how many of them changed.
  Outcome = Data.define(:hosts, :changed)

  # Sets the same context on every host in the fleet with the tag: attributes as Host#set_context! takes them, checked
  # before the first host is touched. Each host has a transaction and an audit entry of its own, so a heartbeat waits for
  # one host at most, and a run that is stopped can be run again: the hosts done already do not change. A host that has
  # lost the tag, or was retired, by the time its row is locked is left alone.
  def self.set_for_tag!(tag, attributes, actor:)
    check!(attributes)
    hosts = Host.in_fleet.tagged(tag)
    results = hosts.order(:id).ids.map do |id|
      Host.transaction { hosts.lock.find_by(id:)&.set_context!(attributes, actor:) }
    end
    Outcome.new(hosts: results.compact.size, changed: results.count(true))
  end

  # Raises ActiveRecord::RecordInvalid, with errors on these attributes only, when one of them is not valid.
  def self.check!(attributes)
    probe = Host.new(attributes.to_h.stringify_keys.slice(*ATTRIBUTES))
    probe.valid?
    (probe.errors.attribute_names.map(&:to_s) - ATTRIBUTES).each { |name| probe.errors.delete(name) }
    raise ActiveRecord::RecordInvalid, probe if probe.errors.any?
  end

  # The rows of a relation that has host_compliance_summaries as `summaries`, whose context has each of the values:
  # { attribute => value }, nil for not set. An owner is found in any case.
  def self.filter(relation, values)
    values.reduce(relation) do |rows, (name, value)|
      raise ArgumentError, "not an attribute: #{name}" unless ATTRIBUTES.include?(name)
      next rows.where("summaries.owner_key = lower(?)", value) if name == "owner" && value

      rows.where(summaries: { (name == "owner" ? "owner_key" : name) => value })
    end
  end

  def owner=(value)
    super(value&.to_s&.unicode_normalize(:nfc)&.squish.presence)
  end

  def environment=(value)
    super(self.class.normalize_environment(value))
  end

  def criticality=(value)
    super(value.presence)
  end

  # Sets the attributes given and leaves the others; nil clears one. Audits the values before and after as an edit of the
  # host. Returns whether anything changed: setting what is already there writes nothing. Refused for a retired host, whose
  # record is kept as it was, checked under the row lock. Only these attributes are checked, so a host whose other fields
  # break a rule of the model (written by SQL, or before the rule) can still be set, and never stops a run over a tag.
  def set_context!(attributes, actor:)
    AssetContext.check!(attributes)
    change_audited!(attributes, permitted: ATTRIBUTES, actor:, validate: false) { raise Host::Retired, "a retired host is kept as it was" if retired? }.any?
  end
end
