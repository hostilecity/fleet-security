module Alerts
  # Turns alert events into messages (FR-6.5, ADR 0042), run by AlertDispatchJob.
  #
  # - Grouping: the first event of a kind opens a window of WINDOW; when it is over, every event of the kind so far
  #   becomes one AlertBatch, and each rule that takes any of them gets one delivery, with counts and the first hosts. So
  #   a CVE that enters CISA's list sends one message a rule, not one a host.
  # - Events join their batch CLAIM at a time, each page a short transaction, so nothing that writes or clears an event (a
  #   heartbeat of a host that comes back) waits longer than a page. A batch's deliveries are written once, in one
  #   transaction with its dispatched_at.
  # - One run at a time (SessionLock). A run that dies leaves its batch open, and the next one finishes it. Events are
  #   found by having no batch, not by id or time, so one that commits late is in the next window, never lost.
  module Dispatch
    LOCK_KEY = 0x616c6470 # "aldp"
    WINDOW = 5.minutes
    CLAIM = 1_000

    module_function

    # Whether a run has anything to do: one index probe a kind.
    def due?(now: Time.current) = AlertBatch.not_dispatched.exists? || due_kinds(now).any?

    # Returns the deliveries made.
    def run!(now: Time.current)
      made = 0
      SessionLock.hold(LOCK_KEY.to_s) do |still_held|
        AlertBatch.not_dispatched.order(:id).each { |batch| made += finish!(batch, still_held) }
        due_kinds(now).each { |kind| made += finish!(AlertBatch.create!(kind:, closed_at: now), still_held) }
      end
      made
    end

    def due_kinds(now) = KINDS.keys.select { |kind| AlertEvent.waiting.exists?(kind:, occurred_at: ..(now - WINDOW)) }

    def finish!(batch, still_held)
      loop do
        still_held.call
        break if claim!(batch) < CLAIM
      end
      still_held.call
      AlertBatch.transaction do
        messages = messages(batch)
        AlertDelivery.insert_all!(messages) if messages.any?
        batch.update!(dispatched_at: Time.current)
        Rails.logger.info("[alerts] #{batch.kind}: #{messages.size} deliveries (batch #{batch.id})")
        messages.size
      end
    end

    def claim!(batch)
      page = AlertEvent.waiting.where(kind: batch.kind, occurred_at: ..batch.closed_at).order(:occurred_at).limit(CLAIM).pluck(:id)
      return 0 if page.empty?

      AlertEvent.transaction { AlertEvent.where(id: AlertEvent.where(id: page).order(:id).lock.select(:id)).update_all(alert_batch_id: batch.id) }
      page.size
    end

    # One delivery row for each rule that takes any of the batch's events. Rules with the same filter share the reads.
    def messages(batch)
      contents = Hash.new { |all, (tags, severity)| all[[ tags, severity ]] = Message.content(batch, tags:, min_severity: severity) }
      now = Time.current
      AlertRule.sending.of_kind(batch.kind).order(:id).filter_map do |rule|
        content = contents[[ rule.tags.sort, rule.min_severity ]] or next
        uid = SecureRandom.uuid
        { uid:, kind: batch.kind, alert_destination_id: rule.alert_destination_id, alert_rule_id: rule.id, alert_batch_id: batch.id,
          body: Message.body(uid:, content:, rule:, now:), state: "pending", next_attempt_at: now, created_at: now }
      end
    end
    private_class_method :due_kinds, :finish!, :claim!, :messages
  end
end
