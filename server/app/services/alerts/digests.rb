module Alerts
  # Daily digests (FR-6.5, ADR 0050), made by Alerts::Dispatch under its lock.
  #
  # - A rule with a digest hour collects: each batch it takes any event of becomes an AlertDigestEntry. At that hour in its time
  #   zone they become one message, which says what holds then: what was over by that time is counted as over.
  # - Nothing collected is no message. A server that was away at the hour sends when it is back, once.
  # - The delivery, the entries' end and the next time commit together, so a run that dies sends nothing twice.
  # - A rule that was changed to send at once sends what it had collected at the next run. Pausing a rule drops it (Setup).
  module Digests
    # The next digest is never further away: a day, and an hour where the clocks go back. A time beyond it was set before the
    # clock was set back.
    FURTHEST = 26.hours

    module_function

    # Rules whose digest is due, and those that collected before they were changed to send at once.
    def due(now)
      AlertRule.where(paused_at: nil).where("alert_rules.next_digest_at <= :now OR alert_rules.next_digest_at > :furthest OR (alert_rules.digest_hour IS NULL AND EXISTS (SELECT 1 FROM alert_digest_entries e WHERE e.alert_rule_id = alert_rules.id))", now:, furthest: now + FURTHEST)
    end

    # The batch waits for the rule's next digest, without what happened while its destination was paused, as a message sent at
    # once leaves it out: by the hour the destination may be resumed. Returns nil: no delivery is made now.
    def add!(rule, batch)
      AlertDigestEntry.insert({ alert_rule_id: rule.id, alert_batch_id: batch.id, events_before: rule.alert_destination.paused_at })
      nil
    end

    # Returns the deliveries made, 0 or 1.
    def make!(rule, now:)
      AlertRule.transaction do
        next 0 unless (rule = due(now).lock.find_by(id: rule.id)) # changed or paused meanwhile

        entries = AlertDigestEntry.where(alert_rule_id: rule.id)
        batches = AlertBatch.where(id: entries.select(:alert_batch_id), kind: rule.kinds).order(:id).pluck(:kind, :id).group_by(&:first).transform_values { |rows| rows.map(&:last) }
        content = Message.digest_content(batches.slice(*KINDS.keys), tags: rule.tags, min_severity: rule.min_severity, digest_of: rule.id)
        entries.delete_all
        rule.update_columns(next_digest_at: rule.digest_after(now)) # not a change of the rule, so not its updated_at
        next 0 unless content

        uid = SecureRandom.uuid
        AlertDelivery.create!(uid:, kind: DIGEST, alert_destination_id: rule.alert_destination_id, alert_rule: rule, body: Message.body(uid:, content:, rule:, now:), state: "pending", next_attempt_at: now, created_at: now)
        Rails.logger.info("[alerts] digest of rule #{rule.id}: #{content[:event_count]} events")
        1
      end
    end
  end
end
