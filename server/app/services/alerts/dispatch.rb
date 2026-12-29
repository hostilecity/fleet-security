module Alerts
  # Turns alert events into messages (FR-6.5, ADR 0042), run by AlertDispatchJob.
  #
  # - Grouping: the first event of a kind opens a window of WINDOW; when it is over, every event of the kind so far
  #   becomes one AlertBatch, and each rule that takes any of them gets one delivery, with counts and the first hosts. So
  #   a CVE that enters CISA's list sends one message a rule, not one a host.
  # - Events join their batch CLAIM at a time, each page a short transaction, so nothing that writes or clears an event (a
  #   heartbeat of a host that comes back) waits longer than a page. A batch's deliveries are written once, in one
  #   transaction with its dispatched_at.
  # - A batch that cannot be made into messages stays open for the next run, and holds up no other: the run goes on, and
  #   fails at its end, so the job is retried and shows on the failed-jobs page.
  # - A destination that is paused gets the events from before it was paused, held until it is resumed (Alerts::Deliver).
  # - A rule that sends once a day gets no delivery but a digest entry: the batch waits for its next digest (Digests), which
  #   this run makes when it is due, after the batches.
  # - One run at a time (SessionLock). A run that dies leaves its batch open, and the next one finishes it. Events are
  #   found by having no batch, not by id or time, so one that commits late is in the next window, never lost.
  module Dispatch
    LOCK_KEY = 0x616c6470 # "aldp"
    WINDOW = 5.minutes
    CLAIM = 1_000

    module_function

    # Whether a run has anything to do: one index probe a kind, and a look at the rules.
    def due?(now: Time.current) = AlertBatch.not_dispatched.exists? || due_kinds(now).any? || Digests.due(now).exists?

    # Returns the deliveries made. A digest that cannot be made is as a batch that cannot be.
    def run!(now: Time.current)
      made = 0
      failed = []
      SessionLock.hold(LOCK_KEY.to_s) do |still_held|
        left = AlertBatch.not_dispatched.order(:id).to_a
        (left + due_kinds(now).map { |kind| AlertBatch.create!(kind:, closed_at: now) }).each do |batch|
          made += finish!(batch, still_held, now)
        rescue SessionLock::Lost
          raise
        rescue StandardError => e
          failed << e
          Rails.logger.error("[alerts] batch #{batch.id} (#{batch.kind}) could not be dispatched: #{e.class.name}: #{e.message}")
        end
        Digests.due(now).order(:id).to_a.each do |rule|
          still_held.call
          made += Digests.make!(rule, now:)
        rescue SessionLock::Lost
          raise
        rescue StandardError => e
          failed << e
          Rails.logger.error("[alerts] the digest of rule #{rule.id} could not be made: #{e.class.name}: #{e.message}")
        end
      end
      raise failed.first if failed.any?

      made
    end

    def due_kinds(now) = KINDS.keys.select { |kind| told_by(now - WINDOW, now).exists?(kind:) }

    # The waiting events up to a time, and those from before the clock was set back.
    def told_by(time, now) = AlertEvent.waiting.merge(AlertEvent.where(occurred_at: ..time).or(AlertEvent.where(occurred_at: (now + AHEAD)..)))

    def finish!(batch, still_held, now)
      loop do
        still_held.call
        break if claim!(batch, now) < CLAIM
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

    def claim!(batch, now)
      page = told_by(batch.closed_at, now).where(kind: batch.kind).order(:occurred_at).limit(CLAIM).pluck(:id)
      return 0 if page.empty?

      AlertEvent.transaction { AlertEvent.where(id: AlertEvent.where(id: page).order(:id).lock.select(:id)).update_all(alert_batch_id: batch.id) }
      page.size
    end

    # One delivery row for each rule that takes any of the batch's events; for one that sends once a day a digest entry instead. Rules with the same filter share the reads.
    def messages(batch)
      contents = Hash.new { |all, (tags, severity, before)| all[[ tags, severity, before ]] = Message.content(batch.kind, batch.id, tags:, min_severity: severity, before:) }
      now = Time.current
      AlertRule.where(paused_at: nil).of_kind(batch.kind).includes(:alert_destination).order(:id).filter_map do |rule|
        content = contents[[ rule.tags.sort, rule.min_severity, rule.alert_destination.paused_at ]] or next
        next Digests.add!(rule, batch) if rule.digest?

        uid = SecureRandom.uuid
        { uid:, kind: batch.kind, alert_destination_id: rule.alert_destination_id, alert_rule_id: rule.id, alert_batch_id: batch.id,
          body: Message.body(uid:, content:, rule:, now:), state: "pending", next_attempt_at: now, created_at: now }
      end
    end
    private_class_method :due_kinds, :told_by, :finish!, :claim!, :messages
  end
end
