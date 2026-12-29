module Alerts
  # Changing destinations and rules (FR-6.5, ADR 0042). bin/rails alerts:* calls these with Audit::SYSTEM; the dashboard
  # will after the second factor, with the operator (ALERT-UI). Each change and its audit entry commit together. A
  # destination's signing secret is returned once, by create_destination! and replace_secret!; its URL and secret are never
  # logged or audited, only its host and port.
  module Setup
    # What is wrong, in words for whoever typed it.
    class Invalid < StandardError; end

    MAX_DESTINATIONS = 20
    MAX_RULES = 50
    MAX_TAGS = 20
    SECRET_PREFIX = "fleet_whs_".freeze

    # The secret is shown once.
    Issued = Data.define(:record, :secret) do
      def inspect = "#<Alerts::Setup::Issued id=#{record.id} [FILTERED]>"
      alias_method :to_s, :inspect
    end

    module_function

    # Looks the address up (outside any transaction) and refuses one alerts are never sent to.
    def create_destination!(name:, url:, actor:)
      uri = checked(url)
      raise Invalid, "there can be at most #{MAX_DESTINATIONS} destinations" if AlertDestination.count >= MAX_DESTINATIONS

      secret = new_secret
      record = AlertDestination.new(name: name.to_s.squish, url: uri.to_s, secret:, address: Webhook.address(uri))
      save!(record, Audit::Actions::ALERT_DESTINATION_CREATED, actor, { "name" => record.name, "address" => record.address })
      Issued.new(record:, secret:)
    end

    # A new signing secret; the old one signs nothing from now on.
    def replace_secret!(destination, actor:)
      secret = new_secret
      destination.assign_attributes(secret:)
      save!(destination, Audit::Actions::ALERT_DESTINATION_SECRET_REPLACED, actor, { "name" => destination.name })
      Issued.new(record: destination, secret:)
    end

    # Refused while a rule sends to it. Its deliveries go with it; the audit log keeps that it was there.
    def delete_destination!(destination, actor:)
      AlertDestination.transaction do
        destination.lock!
        rules = destination.alert_rules.order(:id).pluck(:name)
        raise Invalid, "#{destination.name} is used by #{rules.to_sentence}: delete #{'that rule'.pluralize(rules.size)} first" if rules.any?

        AlertDelivery.where(alert_destination: destination).delete_all
        destination.destroy!
        Audit.record(actor:, action: Audit::Actions::ALERT_DESTINATION_DELETED, target: destination, changes: { "name" => destination.name, "address" => destination.address })
      end
    end

    def create_rule!(name:, destination:, kinds:, actor:, tags: [], min_severity: "low")
      raise Invalid, "there can be at most #{MAX_RULES} rules" if AlertRule.count >= MAX_RULES

      kinds = kinds!(kinds)
      tags = tags!(tags, kinds)
      record = AlertRule.new(name: name.to_s.squish, alert_destination: destination, kinds:, tags:, min_severity: severity!(min_severity, kinds))
      save!(record, Audit::Actions::ALERT_RULE_CREATED, actor,
            { "name" => record.name, "destination" => destination.name, "kinds" => kinds, "tags" => tags, "minimum_severity" => min_severity.to_s })
      record
    end

    def delete_rule!(rule, actor:)
      AlertRule.transaction do
        rule.destroy!
        Audit.record(actor:, action: Audit::Actions::ALERT_RULE_DELETED, target: rule, changes: { "name" => rule.name })
      end
    end

    TOGGLES = { AlertDestination => [ Audit::Actions::ALERT_DESTINATION_RESUMED, Audit::Actions::ALERT_DESTINATION_PAUSED ],
                AlertRule => [ Audit::Actions::ALERT_RULE_RESUMED, Audit::Actions::ALERT_RULE_PAUSED ] }.freeze

    # Pauses or resumes a destination or rule. Returns false, with nothing written, when it is so already.
    def enable!(record, enabled, actor:)
      record.transaction do
        record.lock!
        next false if record.paused_at.nil? == enabled

        record.update!(paused_at: enabled ? nil : Time.current)
        Audit.record(actor:, action: TOGGLES.fetch(record.class)[enabled ? 0 : 1], target: record, changes: { "name" => record.name, "enabled" => [ !enabled, enabled ] })
        true
      end
    end

    # Sends a test message and returns its delivery. Audited first: it makes the server call out.
    def test!(destination, actor:)
      AlertDestination.transaction do
        Audit.record(actor:, action: Audit::Actions::ALERT_DESTINATION_TESTED, target: destination, changes: { "name" => destination.name, "address" => destination.address })
      end
      Deliver.test!(destination)
    end

    def checked(url)
      Webhook.parse(url).tap { |uri| AddressGuard.resolve(uri.hostname) }
    rescue Webhook::InvalidUrl, AddressGuard::Refused, AddressGuard::Unresolved => e
      raise Invalid, e.message
    end

    def kinds!(kinds)
      kinds = Array(kinds).map(&:to_s).uniq
      kinds = KINDS.keys if kinds == %w[all]
      unknown = kinds - KINDS.keys
      raise Invalid, "unknown event kinds: #{unknown.join(', ')}" if unknown.any?
      raise Invalid, "name at least one event kind" if kinds.empty?

      kinds
    end

    # Tags pick hosts, so a kind that is about none would never be sent by a rule with tags: refused, not left silent.
    def tags!(tags, kinds)
      tags = Array(tags).map { |tag| Host.normalize_tag(tag) }.compact_blank.uniq.sort
      bad = tags.reject { |tag| tag.match?(Host::TAG_FORMAT) }
      raise Invalid, "not a tag: #{bad.join(', ')}" if bad.any?
      raise Invalid, "a rule can have at most #{MAX_TAGS} tags" if tags.size > MAX_TAGS

      hostless = tags.any? ? kinds.reject { |kind| KINDS.fetch(kind).host } : []
      raise Invalid, "#{hostless.to_sentence} #{'is'.pluralize(hostless.size)} not about a host, so a rule with tags would never send it: make a rule without tags for it" if hostless.any?

      tags
    end

    # Likewise a minimum above the severity every event of the kind has.
    def severity!(name, kinds)
      minimum = SEVERITIES[name.to_s] or raise Invalid, "the minimum severity is one of #{SEVERITIES.keys.join(', ')}"
      never = kinds.select { |kind| (own = KINDS.fetch(kind).severity) && SEVERITIES.fetch(own) < minimum }
      raise Invalid, "#{never.to_sentence} #{'is'.pluralize(never.size)} never as severe as #{name}, so this rule would never send it" if never.any?

      minimum
    end

    def new_secret = "#{SECRET_PREFIX}#{SecureRandom.urlsafe_base64(32)}"

    def save!(record, action, actor, changes)
      record.transaction do
        record.save!
        Audit.record(actor:, action:, target: record, changes:)
      end
    rescue ActiveRecord::RecordInvalid => e
      raise Invalid, e.record.errors.full_messages.to_sentence
    end

    private_class_method :checked, :kinds!, :tags!, :severity!, :new_secret, :save!
  end
end
