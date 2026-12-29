# Slack, Microsoft Teams and email destinations, and rules that send once a day (ALERT-CHANNELS #549, FR-6.5, ADR 0050).
class AddChannelsAndDigestsToAlerts < ActiveRecord::Migration[8.1]
  CHANNELS = %w[webhook slack teams email].freeze

  def change
    change_table :alert_destinations, bulk: true do |t|
      t.string :channel, limit: 16, null: false, default: "webhook"
      t.datetime :rests_until # it asked to wait (Retry-After): no job sends it anything before
      t.check_constraint "channel IN (#{CHANNELS.map { |channel| "'#{channel}'" }.join(', ')})", name: "alert_destinations_channel_valid"
    end
    # Only a webhook is signed, and an email goes to an address (the column every destination shows) through the server's own mail server.
    change_column_null :alert_destinations, :url, true
    change_column_null :alert_destinations, :secret, true
    add_check_constraint :alert_destinations, "(url IS NULL) = (channel = 'email') AND (secret IS NOT NULL) = (channel = 'webhook')", name: "alert_destinations_whole"

    change_table :alert_rules, bulk: true do |t|
      t.integer :digest_hour, limit: 2      # null: each message at once
      t.string :digest_time_zone, limit: 64 # an IANA name
      t.datetime :next_digest_at
      t.check_constraint "digest_hour BETWEEN 0 AND 23", name: "alert_rules_digest_hour_valid"
      t.check_constraint "(digest_hour IS NULL) = (digest_time_zone IS NULL) AND (digest_hour IS NULL) = (next_digest_at IS NULL)", name: "alert_rules_digest_whole"
    end

    # The batches a rule tells in its next digest.
    create_table :alert_digest_entries, primary_key: %i[alert_rule_id alert_batch_id] do |t|
      t.references :alert_rule, null: false, index: false, foreign_key: { on_delete: :cascade }
      t.references :alert_batch, null: false, foreign_key: true
      t.datetime :events_before # its events from then on are not told: the destination was paused
    end
  end
end
