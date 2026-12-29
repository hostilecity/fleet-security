module Alerts
  # Sends the deliveries that are due (FR-6.5, ADR 0042), run by AlertDeliveryJob.
  #
  # - At least once: a try is committed as started (state sending, one more attempt) before the request, and its result
  #   after. A server that dies in between cannot know whether the message arrived; ABANDONED later the delivery is due
  #   again, with the same id, so a receiver that keeps the ids it has handled takes it once. Order is not promised.
  # - Retries: TRIES in all, after RETRY_AFTER, about a day; then it is failed, and logged. A delivery older than EXPIRES
  #   (its destination was paused, or had too many waiting) fails unsent: old news is not sent as new.
  # - One run at a time, one request at a time, for at most BUDGET; the next minute's run goes on.
  # - A destination belongs to a server: the one mail server for every email address, the host and port of its URL for the
  #   others. One that does not answer is left alone for the rest of the run with all its destinations, so it costs a run one
  #   try. One that takes longer than SLOW, or has a message that failed before, goes after the others, as often as there is
  #   time. Only once a run one of these goes while a healthy one waits for its GAP, so that a long backlog there does not keep
  #   one that works again waiting. Among equals the one tried longest ago goes first.
  # - Rate limits: a chat's server and the mail server get at most one message in GAP, however many channels or addresses are
  #   there. Another destination goes meanwhile, so a chat slows no webhook. Only a test goes at once. A destination that answers 429 or 503 with Retry-After gets nothing before
  #   that is over, REST_MAX at most. A mail server that refuses a message for good is not asked again.
  module Deliver
    LOCK_KEY = 0x616c6476 # "aldv"
    RETRY_AFTER = [ 1.minute, 5.minutes, 15.minutes, 1.hour, 3.hours, 7.hours, 13.hours ].freeze
    TRIES = RETRY_AFTER.size + 1
    ABANDONED = 2.minutes
    EXPIRES = 2.days
    BUDGET = 45
    GAP = 1 # second
    SLOW = 3 # seconds
    REST_MAX = 1.hour

    module_function

    def due?(now: Time.current) = AlertDelivery.due(now).exists?

    # Returns how many tries were made.
    def run!(budget: BUDGET)
      tried = 0
      SessionLock.hold(LOCK_KEY.to_s) do |still_held|
        stop_at = clock + budget
        resting, slow, tried_at = Set.new, Set.new, {}
        spare = true
        while clock < stop_at && (destination, wait, last = next_destination(resting, slow, tried_at, spare:))
          still_held.call
          next sleep(wait) if wait.positive?
          next unless (delivery = AlertDelivery.due(Time.current).where(alert_destination: destination).order(:next_attempt_at, :id).first) # sent or deleted meanwhile
          next give_up!(delivery) if over?(delivery)

          spare = false if last
          started = tried_at[server(destination)] = clock
          result = attempt!(delivery)
          resting << destination.id if result.unreachable
          resting << server(destination) if result.down
          slow << server(destination) if clock - started > SLOW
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

    # The destination whose turn it is, how many seconds it has to wait for its GAP, and whether it is one of the last (slow, or
    # failing). nil when nothing is due. There are at most Setup::MAX_DESTINATIONS.
    def next_destination(resting, slow, tried_at, spare:)
      now = Time.current
      due = AlertDelivery.due(now).group(:alert_destination_id).minimum(:next_attempt_at)
      return if due.empty?

      all = AlertDestination.all.to_a
      failing = AlertDelivery.where(state: %w[pending sending], attempts: 1..).distinct.pluck(:alert_destination_id).to_set
      last = slow | all.select { |destination| failing.include?(destination.id) }.map { |destination| server(destination) }
      waits = all.group_by { |destination| server(destination) }.to_h { |server, there| [ server, gap(tried_at[server], there.filter_map(&:last_attempt_at).max, now) ] }

      all.select { |destination| due.key?(destination.id) && !resting.include?(destination.id) && !resting.include?(server(destination)) }
         .map { |destination| [ destination, destination.paced? ? waits.fetch(server(destination)) : 0, last.include?(server(destination)) ] }
         .min_by { |destination, wait, late| [ turn(wait, late, spare), wait, destination.last_attempt_at.to_f, due.fetch(destination.id).to_f, destination.id ] }
    end

    def turn(wait, late, spare)
      return wait.zero? ? 0 : 2 unless late

      spare && wait.zero? ? 1 : 3
    end

    # What is left of a server's GAP: by the clock that only goes forward, or for its first message in a run by the time stored,
    # unless that is still to come, since the other clock can be set back.
    def gap(tried_at, stored, now)
      since = tried_at ? clock - tried_at : (now - stored if stored)
      since&.between?(0, GAP) ? GAP - since : 0
    end

    def server(destination) = destination.email? ? "the mail server" : destination.address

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

    private_class_method :next_destination, :turn, :gap, :server, :over?, :give_up!, :attempt!, :outcome, :send_to, :log_failed, :clock
  end
end
