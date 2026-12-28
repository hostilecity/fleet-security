module Alerts
  # Changing destinations and rules (FR-6.5, ADR 0042). bin/rails alerts:* calls these with Audit::SYSTEM, and the dashboard
  # (ALERT-UI #548) with the operator. Each change and its audit entry commit together. A destination's signing secret is
  # returned once, by create_destination! and replace_secret!; its URL and secret are never logged or audited, only its host
  # and port.
  #
  # confirm: the dashboard's second factor, for everything that changes a destination, and for pausing and deleting a rule. It is called inside the change's
  # transaction, before anything is written, and holds the operator's factor until the commit; only true goes on, and
  # anything else returns UNCONFIRMED with what the check itself wrote (a counted wrong code) kept. So no caller can write
  # without a check that passed, whatever other requests do meanwhile. What is refused after a check that passed is returned from
  # the block, not raised, and raised after the commit: a rollback would give the code back and lose its audit entry. The rake tasks give none: they need a shell on the server.
  module Setup
    # One thing that is wrong. field: which value (name, url, kinds, tags, min_severity), or base. kinds: the event kinds it is about.
    Problem = Data.define(:field, :message, :kinds) do
      def initialize(field:, message:, kinds: []) = super
    end

    # What is wrong, in words for whoever typed it: every problem found, each with its field.
    class Invalid < StandardError
      attr_reader :problems

      def initialize(problems)
        @problems = problems.is_a?(String) ? [ Problem.new(field: :base, message: problems) ] : Array(problems)
        super(@problems.map(&:message).join("; "))
      end
    end

    UNCONFIRMED = :unconfirmed

    MAX_DESTINATIONS = 20
    MAX_RULES = 50
    MAX_TAGS = 20
    # Messages one operator can send again within RESEND_WINDOW. One job sends every alert, so a flood would delay the real ones.
    MAX_RESENDS = 20
    RESEND_WINDOW = 15.minutes
    LOOKUP_TIMEOUT = 3 # seconds a name look-up may hold the web request that saves a destination
    LOCK_KEY = "alerts.setup".freeze
    SECRET_PREFIX = "fleet_whs_".freeze

    # The secret is shown once.
    Issued = Data.define(:record, :secret) do
      def inspect = "#<Alerts::Setup::Issued id=#{record.id} [FILTERED]>"
      alias_method :to_s, :inspect
    end

    module_function

    # Looks the address up (outside any transaction) and refuses one alerts are never sent to.
    def create_destination!(name:, url:, actor:, confirm: nil)
      record = AlertDestination.new(name: name.to_s.squish)
      uri = destination_uri!(record, url)
      full = -> { Invalid.new("there can be at most #{MAX_DESTINATIONS} destinations") if AlertDestination.count >= MAX_DESTINATIONS }
      refusal = full.call
      raise refusal if refusal # before a code is asked for, and again below, one at a time

      secret = new_secret
      record.assign_attributes(url: uri.to_s, secret:, address: Webhook.address(uri))
      confirmed(confirm) do
        one_at_a_time!
        refusal = full.call
        next refusal if refusal

        save!(record, Audit::Actions::ALERT_DESTINATION_CREATED, actor, { "name" => record.name, "address" => record.address })
        Issued.new(record:, secret:)
      end
    end

    # A new name, and with url: a new address; blank keeps the one it has, which is never shown. The signing secret stays.
    # Messages already waiting go to the new address. Returns whether anything changed.
    def update_destination!(destination, name:, actor:, url: nil, confirm: nil)
      name = name.to_s.squish
      uri = destination_uri!(AlertDestination.new(name:), url, keep: true)
      confirmed(confirm) do
        destination.lock!
        before = destination.slice(:name, :address)
        moved = uri && uri.to_s != destination.url
        destination.name = name
        destination.assign_attributes(url: uri.to_s, address: Webhook.address(uri)) if moved
        next false unless destination.changed?

        # The host and port can stay the same when only the path changed, so the entry says that the URL was replaced.
        save!(destination, Audit::Actions::ALERT_DESTINATION_UPDATED, actor,
              { "name" => destination.name, **changed(before, destination.slice(:name, :address)), **(moved ? { "url_replaced" => true } : {}) })
        true
      end
    end

    # A new signing secret; the old one signs nothing from now on.
    def replace_secret!(destination, actor:, confirm: nil)
      secret = new_secret
      confirmed(confirm) do
        destination.lock!
        destination.assign_attributes(secret:)
        save!(destination, Audit::Actions::ALERT_DESTINATION_SECRET_REPLACED, actor, { "name" => destination.name })
        Issued.new(record: destination, secret:)
      end
    end

    # Refused while a rule sends to it. Its deliveries go with it; the audit log keeps that it was there.
    def delete_destination!(destination, actor:, confirm: nil)
      confirmed(confirm) do
        destination.lock!
        rules = destination.alert_rules.order(:id).pluck(:name)
        next Invalid.new("#{destination.name} is used by #{rules.to_sentence}: delete #{'that rule'.pluralize(rules.size)} first") if rules.any?

        AlertDelivery.where(alert_destination: destination).delete_all
        destination.destroy!
        Audit.record(actor:, action: Audit::Actions::ALERT_DESTINATION_DELETED, target: destination, changes: { "name" => destination.name, "address" => destination.address })
      end
    end

    def create_rule!(name:, destination:, kinds:, actor:, tags: [], min_severity: "low")
      record = AlertRule.new
      attributes = rule_attributes!(record, name:, destination:, kinds:, tags:, min_severity:)
      record.assign_attributes(attributes)
      AlertRule.transaction do
        one_at_a_time!
        raise Invalid, "there can be at most #{MAX_RULES} rules" if AlertRule.count >= MAX_RULES

        save!(record, Audit::Actions::ALERT_RULE_CREATED, actor, described(record))
      end
      record
    end

    # Returns whether anything changed. What the rule was still collecting is told, or not, by what it says when that is sent.
    def update_rule!(rule, name:, destination:, kinds:, actor:, tags: [], min_severity: "low")
      attributes = rule_attributes!(AlertRule.new, name:, destination:, kinds:, tags:, min_severity:)
      rule.transaction do
        rule.lock!
        before = described(rule)
        rule.assign_attributes(attributes)
        next false unless rule.changed?

        save!(rule, Audit::Actions::ALERT_RULE_UPDATED, actor, { "name" => rule.name, **changed(before, described(rule)) })
        true
      end
    end

    def delete_rule!(rule, actor:, confirm: nil)
      confirmed(confirm) do
        rule.lock!
        rule.destroy!
        Audit.record(actor:, action: Audit::Actions::ALERT_RULE_DELETED, target: rule, changes: { "name" => rule.name })
      end
    end

    TOGGLES = { AlertDestination => [ Audit::Actions::ALERT_DESTINATION_RESUMED, Audit::Actions::ALERT_DESTINATION_PAUSED ],
                AlertRule => [ Audit::Actions::ALERT_RULE_RESUMED, Audit::Actions::ALERT_RULE_PAUSED ] }.freeze

    # Pauses or resumes a destination or rule. Returns false, with nothing written, when it is so already.
    def enable!(record, enabled, actor:, confirm: nil)
      confirmed(confirm) do
        record.lock!
        next false if record.paused_at.nil? == enabled

        record.update!(paused_at: enabled ? nil : Time.current)
        Audit.record(actor:, action: TOGGLES.fetch(record.class)[enabled ? 0 : 1], target: record, changes: { "name" => record.name, "enabled" => [ !enabled, enabled ] })
        true
      end
    end

    # Sends a test message and returns its delivery. Audited first: it makes the server call out. One at a time for the
    # whole server: the sender's web request waits for the answer, and there are few threads for them and the agents. One that
    # its server never finished counts until Deliver takes it as lost.
    def test!(destination, actor:)
      delivery = AlertDestination.transaction do
        operator(actor)&.lock! # first, as a confirmed change does: the delivery names the operator, so the other order can deadlock
        one_at_a_time!
        destination.lock!
        raise Invalid, "another test message is still waiting for its answer: try again in a few seconds" if AlertDelivery.exists?(kind: TEST, state: "sending", next_attempt_at: Time.current..)

        Audit.record(actor:, action: Audit::Actions::ALERT_DESTINATION_TESTED, target: destination, changes: { "name" => destination.name, "address" => destination.address })
        Deliver.new_test!(destination, sent_by: operator(actor))
      end
      Deliver.test!(destination, delivery:)
    end

    # Sends a message again (delivered or given up), or now rather than at its next try. Again is a new delivery with an id
    # of its own: the old one keeps what became of it, and a receiver that leaves out the ids it has handled takes the new
    # one. Not while a copy of it waits, and at most MAX_RESENDS an operator in RESEND_WINDOW. A test is sent as a new test, at
    # once. Returns the delivery to look at.
    def resend!(delivery, actor:)
      destination = delivery.alert_destination
      return test!(destination, actor:) if delivery.kind == TEST

      AlertDestination.transaction do
        operator(actor)&.lock! # so requests at the same time are counted one after the other
        destination.lock! # before its deliveries, as delete_destination!
        delivery.lock!
        raise Invalid, "#{destination.name} is paused, so nothing is sent to it: resume it first" if destination.paused_at
        raise Invalid, "this message is being sent now" if delivery.state == "sending"

        waiting = delivery.state == "pending" && !delivery.expired?
        refuse_flood!(delivery, actor) unless waiting

        Audit.record(actor:, action: Audit::Actions::ALERT_DESTINATION_RESENT, target: destination,
                     changes: { "name" => destination.name, "address" => destination.address, "delivery" => delivery.uid })
        now = Time.current
        next delivery.tap { |pending| pending.update!(next_attempt_at: now) } if waiting

        uid = SecureRandom.uuid
        AlertDelivery.create!(uid:, kind: delivery.kind, alert_destination: destination, alert_rule_id: delivery.alert_rule_id, resent_from_id: delivery.resent_from_id || delivery.id, sent_by_operator: operator(actor),
                              body: Message.renewed(delivery.body, uid:, now:), state: "pending", next_attempt_at: now, created_at: now)
      end
    end

    def confirmed(confirm)
      gone = nil
      result = AlertDestination.transaction do
        next UNCONFIRMED unless confirm.nil? || confirm.call == true

        yield
      rescue ActiveRecord::RecordNotFound => e # deleted since the page was opened: found by its lock, before anything is written
        gone = e
      end
      raise gone if gone
      raise result if result.is_a?(Invalid)

      result
    end

    # Held until the commit, by what counts first and writes after.
    def one_at_a_time! = AlertDestination.connection.execute("SELECT pg_advisory_xact_lock(hashtext(#{AlertDestination.connection.quote(LOCK_KEY)}))")

    def refuse_flood!(delivery, actor)
      copies = AlertDelivery.where(resent_from_id: delivery.resent_from_id || delivery.id, state: %w[pending sending], created_at: Deliver::EXPIRES.ago..)
      raise Invalid, "this message is already waiting to be sent again" if copies.exists?

      sent = AlertDelivery.where(sent_by_operator: operator(actor), created_at: RESEND_WINDOW.ago..).where.not(kind: TEST).count
      raise Invalid, "you sent #{MAX_RESENDS} messages again within #{RESEND_WINDOW.in_minutes.to_i} minutes: wait a little, so that new alerts are not held up" if sent >= MAX_RESENDS
    end

    # The checked URL, or every problem with it and the name. keep: a blank one is no change.
    def destination_uri!(record, url, keep: false)
      problems = name_problems(record)
      uri = checked(url) unless keep && url.blank?
      problems.any? ? raise(Invalid, problems) : uri
    rescue Webhook::InvalidUrl, AddressGuard::Refused, AddressGuard::Unresolved => e
      raise Invalid, [ *problems, Problem.new(field: :url, message: e.message) ]
    end

    def checked(url)
      uri = Webhook.parse(url)
      Timeout.timeout(LOOKUP_TIMEOUT) { AddressGuard.resolve(uri.hostname) }
      uri
    rescue Timeout::Error
      raise AddressGuard::Unresolved, "#{uri.hostname} could not be looked up within #{LOOKUP_TIMEOUT} seconds"
    end

    def name_problems(record)
      record.validate
      record.errors.full_messages_for(:name).map { |message| Problem.new(field: :name, message:) }
    end

    # What a rule is made of, checked, or every problem with it.
    def rule_attributes!(record, name:, destination:, kinds:, tags:, min_severity:)
      record.name = name.to_s.squish
      problems = name_problems(record)
      problems << Problem.new(field: :destination, message: "choose a destination") unless destination
      check = lambda do |&block|
        block.call
      rescue Invalid => e
        problems.concat(e.problems)
        nil
      end
      kinds = check.() { kinds!(kinds) } || []
      attributes = { name: record.name, alert_destination: destination, kinds:, tags: check.() { tags!(tags, kinds) }, min_severity: check.() { severity!(min_severity, kinds) } }
      problems.any? ? raise(Invalid, problems) : attributes
    end

    def kinds!(kinds)
      kinds = Array(kinds).map(&:to_s).uniq
      kinds = KINDS.keys if kinds == %w[all]
      unknown = kinds - KINDS.keys
      invalid!(:kinds, "unknown event kinds: #{unknown.join(', ')}") if unknown.any?
      invalid!(:kinds, "name at least one event kind") if kinds.empty?

      KINDS.keys & kinds
    end

    # Tags pick hosts, so a kind that is about none would never be sent by a rule with tags: refused, not left silent.
    def tags!(tags, kinds)
      tags = Array(tags).map { |tag| Host.normalize_tag(tag) }.compact_blank.uniq.sort
      bad = tags.reject { |tag| tag.match?(Host::TAG_FORMAT) }
      invalid!(:tags, "not a tag: #{bad.join(', ')}") if bad.any?
      invalid!(:tags, "a rule can have at most #{MAX_TAGS} tags") if tags.size > MAX_TAGS

      hostless = tags.any? ? kinds.reject { |kind| KINDS.fetch(kind).host } : []
      if hostless.any?
        invalid!(:tags, "#{hostless.to_sentence} #{'is'.pluralize(hostless.size)} not about a host, so a rule with tags would never send it: make a rule without tags for it", kinds: hostless)
      end

      tags
    end

    # Likewise a minimum above the severity every event of the kind has.
    def severity!(name, kinds)
      minimum = SEVERITIES[name.to_s] or invalid!(:min_severity, "the minimum severity is one of #{SEVERITIES.keys.join(', ')}")
      never = kinds.select { |kind| (own = KINDS.fetch(kind).severity) && SEVERITIES.fetch(own) < minimum }
      invalid!(:min_severity, "#{never.to_sentence} #{'is'.pluralize(never.size)} never as severe as #{name}, so this rule would never send it", kinds: never) if never.any?

      minimum
    end

    def invalid!(field, message, kinds: []) = raise(Invalid, [ Problem.new(field:, message:, kinds:) ])

    # A rule as the audit log records it.
    def described(rule)
      { "name" => rule.name, "destination" => rule.alert_destination.name, "kinds" => rule.kinds, "tags" => rule.tags, "minimum_severity" => SEVERITIES.key(rule.min_severity) }
    end

    # { field => [before, after] } of what differs.
    def changed(before, after) = after.filter_map { |field, value| [ field.to_s, [ before[field], value ] ] if before[field] != value }.to_h

    def new_secret = "#{SECRET_PREFIX}#{SecureRandom.urlsafe_base64(32)}"

    # The operator who sends a message, for the list of deliveries; none for the system.
    def operator(actor) = (actor if actor.is_a?(Operator))

    def save!(record, action, actor, changes)
      record.transaction do
        record.save!
        Audit.record(actor:, action:, target: record, changes:)
      end
    rescue ActiveRecord::InvalidForeignKey
      raise Invalid, [ Problem.new(field: :destination, message: "that destination was deleted") ]
    end

    private_class_method :confirmed, :one_at_a_time!, :refuse_flood!, :destination_uri!, :checked, :name_problems, :rule_attributes!, :kinds!, :tags!, :severity!, :invalid!, :described, :changed, :new_secret, :operator, :save!
  end
end
