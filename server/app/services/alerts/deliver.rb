module Alerts
  # Sends the deliveries that are due (FR-6.5, ADR 0042), run by AlertDeliveryJob.
  #
  # - At least once: a try is committed as started (state sending, one more attempt) before the request, and its result
  #   after. A server that dies in between cannot know whether the message arrived; ABANDONED later the delivery is due
  #   again, with the same id, so a receiver that keeps the ids it has handled takes it once. Order is not promised.
  # - Retries: TRIES in all, after RETRY_AFTER, about a day; then it is failed, and logged. A delivery older than EXPIRES
  #   (its destination was paused, or had too many waiting) fails unsent: old news is not sent as new.
  # - One run at a time, one request at a time, for at most BUDGET; the next minute's run goes on. The destination tried
  #   longest ago goes first, and one that does not answer is left alone for the rest of the run, so a dead destination
  #   costs a run one timeout. A few of them delay the others by a run or two, never for good.
  # - Rate limits: a chat or a mail server gets at most one message in GAP. One that answers 429 or 503 with Retry-After gets nothing before
  #   that is over, REST_MAX at most. A mail server that refuses a message for good is not asked again.
  module Deliver
    LOCK_KEY = 0x616c6476 # "aldv"
    RETRY_AFTER = [ 1.minute, 5.minutes, 15.minutes, 1.hour, 3.hours, 7.hours, 13.hours ].freeze
    TRIES = RETRY_AFTER.size + 1
    ABANDONED = 2.minutes
    EXPIRES = 2.days
    BUDGET = 45
    GAP = 1 # second
    REST_MAX = 1.hour

    module_function

    def due?(now: Time.current) = AlertDelivery.due(now).exists?

    # Returns how many tries were made.
    def run!(budget: BUDGET)
      tried = 0
      SessionLock.hold(LOCK_KEY.to_s) do |still_held|
        stop_at = clock + budget
        resting = []
        while clock < stop_at && (delivery = next_due(resting))
          still_held.call
          next give_up!(delivery) if over?(delivery)

          leave_a_gap(delivery.alert_destination)
          resting << delivery.alert_destination_id if attempt!(delivery).unreachable
          tried += 1
        end
      end
      tried
    end

    # Sends a test message now, once, and records it. Returns the delivery.
    def test!(destination, delivery: new_test!(destination))
      attempt!(delivery)
      delivery.reload
    end

    def new_test!(destination, sent_by: nil, now: Time.current)
      uid = SecureRandom.uuid
      AlertDelivery.create!(uid:, kind: TEST, alert_destination: destination, sent_by_operator: sent_by, body: Message.body(uid:, content: Message.test_content, rule: nil, now:),
                            state: "sending", next_attempt_at: now + ABANDONED, created_at: now) # never due, so no job sends it too
    end

    def next_due(resting)
      AlertDelivery.due(Time.current).where.not(alert_destination_id: resting).includes(:alert_destination).references(:alert_destination)
                   .order(Arel.sql("alert_destinations.last_attempt_at NULLS FIRST, alert_deliveries.next_attempt_at, alert_deliveries.id")).first
    end

    # The destination tried longest ago comes first, so this waits only when no other has anything due.
    def leave_a_gap(destination)
      return if destination.webhook? || destination.last_attempt_at.nil?

      wait = GAP - (Time.current - destination.last_attempt_at)
      sleep(wait.clamp(0, GAP)) if wait.positive?
    end

    def over?(delivery) = delivery.attempts >= TRIES || delivery.created_at < EXPIRES.ago

    def give_up!(delivery)
      error = delivery.state == "sending" ? "the server stopped during the last try" : delivery.error
      error = [ "not delivered within #{EXPIRES.in_days.to_i} days", error ].compact.join("; ") if delivery.attempts < TRIES
      delivery.update!(state: "failed", next_attempt_at: nil, error: error&.truncate(300))
      log_failed(delivery)
    end

    def attempt!(delivery)
      now = Time.current
      delivery.update!(state: "sending", attempts: delivery.attempts + 1, last_attempt_at: now, next_attempt_at: now + ABANDONED)
      destination = delivery.alert_destination
      destination.update_columns(last_attempt_at: now)
      result = send_to(destination, delivery)
      rest = [ result.rest.seconds, REST_MAX ].min if result.rest
      destination.update_columns(rests_until: rest&.from_now) if rest || destination.rests_until
      delivery.update!(response_code: result.code, error: result.error, **outcome(delivery, result, rest))
      Rails.logger.info("[alerts] delivery #{delivery.uid} (#{delivery.kind}) to destination #{destination.id}, try #{delivery.attempts}: #{result.error || "HTTP #{result.code}"}")
      log_failed(delivery) if delivery.state == "failed"
      result
    end

    def outcome(delivery, result, rest)
      return { state: "delivered", delivered_at: Time.current, next_attempt_at: nil } if result.delivered?
      return { state: "failed", next_attempt_at: nil } if delivery.kind == TEST || result.final || delivery.attempts >= TRIES

      { state: "pending", next_attempt_at: Time.current + [ RETRY_AFTER.fetch(delivery.attempts - 1), rest ].compact.max }
    end

    # A fault of the server's own (the encryption key changed, a bug) is that delivery's failed try, reported, so it never
    # stops the others.
    def send_to(destination, delivery)
      case destination.channel
      when "webhook" then Webhook.post(url: destination.url, secret: destination.secret, uid: delivery.uid, kind: delivery.kind, body: delivery.body)
      when "slack" then Webhook.post(url: destination.url, body: Slack.body(delivery.message))
      when "teams" then Webhook.post(url: destination.url, body: Teams.body(delivery.message))
      when "email" then Email.post(to: destination.address, uid: delivery.uid, message: delivery.message, at: delivery.created_at)
      end
    rescue ActiveRecord::Encryption::Errors::Base
      Webhook::Result.new(code: nil, error: "the destination cannot be decrypted: FLEET_ENCRYPTION_KEY changed, so make the destination again", unreachable: true)
    rescue StandardError => e
      Rails.error.report(e, handled: true, source: "alerts", context: { delivery: delivery.id })
      Webhook::Result.new(code: nil, error: "an error on this server (#{e.class.name})", unreachable: true)
    end

    def log_failed(delivery) = Rails.logger.error("[alerts] delivery #{delivery.uid} to destination #{delivery.alert_destination_id} failed: #{delivery.error}")

    def clock = Process.clock_gettime(Process::CLOCK_MONOTONIC)

    private_class_method :next_due, :leave_a_gap, :over?, :give_up!, :attempt!, :outcome, :send_to, :log_failed, :clock
  end
end
