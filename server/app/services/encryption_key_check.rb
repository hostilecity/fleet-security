# Whether FLEET_ENCRYPTION_KEY is the key this database's encrypted values were made with (FR-6.15, ADR 0049 section 6; threat
# model J8): the second factors, and where alerts go. With another key everything starts, and all of them silently stop
# working. ops/compose/fleet asks before it starts the server (bin/rails encryption:check). The boot does not, so other deployments are as before.
#
# The database keeps a check value: an HMAC under a key derived from the encryption key for this alone. It tells nothing
# about the encryption key or the keys derived for second factors, and is one more value of the kind recovery codes already
# are. It lives in Rails' own key-value table, which every dump holds, so a restored backup is checked too. A database that
# has encrypted values but no check value yet is judged by whether they can be read. If every stored secret can be read, that also
# outweighs a check value that differs: it is the proof itself. If only some can, they are of two keys, and neither is right.
# One case apart: alert destinations stay when a key is given up, and nobody can read them until they are made again. So once
# this key's check value is stored, a destination it cannot read is told, and stops nothing.
module EncryptionKeyCheck
  class Mismatch < StandardError
    def initialize(reads, fails)
      super(reads.zero? ? "it is not the one that this database's encrypted values were made with" :
                          "it reads #{reads} of the stored secrets and cannot read #{fails}, so they were made with two keys")
    end
  end

  # Every encrypted column there is, by model (encryption_key_check_spec fails when one is missing here). kept: giving up a key
  # leaves the rows, unreadable; the others go. loss: what a person is told before it, for how many rows. scope: the rows that count,
  # where not all do.
  Kind = Data.define(:model, :columns, :kept, :loss, :scope) do
    def initialize(scope: :all, **) = super

    def records = model.constantize.public_send(scope)
    def there? = model.constantize.table_exists?

    # The rows with something encrypted in them.
    def rows = columns.map { |column| records.where.not(column => nil) }.reduce(:or).select(:id, *columns).to_a
  end
  ENCRYPTED = [
    Kind.new(model: "SecondFactor", columns: %i[secret], kept: false, loss: lambda { |count|
      "the second factor of #{count} #{'operator'.pluralize(count)}. Will be removed. Until they set up a new one, their Google account alone is enough to do so in their name"
    }),
    # Of an ended session it is of no use to anyone, so it says nothing against a key.
    Kind.new(model: "OperatorSession", columns: %i[pending_second_factor_secret], kept: false, scope: :live, loss: ->(count) { "#{count} #{'set-up'.pluralize(count)} of a second factor, half done. Will be removed" }),
    Kind.new(model: "AlertDestination", columns: %i[url secret], kept: true, loss: lambda { |count|
      "the address, and a webhook's signing secret, of #{count} alert #{'destination'.pluralize(count)}. No alert reaches #{count == 1 ? 'it' : 'them'} until you make #{count == 1 ? 'it' : 'each'} again and move its rules to the new one. Then delete the old #{'one'.pluralize(count)}"
    })
  ].freeze

  # What giving up the key costs: losses, a sentence for each kind of row that goes or can no longer be read, and how many
  # stored secrets the present key reads and does not read.
  Cost = Data.define(:losses, :reads, :fails)

  NAME = "fleet_encryption_key_check".freeze
  TABLE = "ar_internal_metadata".freeze
  SOURCE = "bin/rails encryption:check NEW_KEY=1 on the server".freeze

  module_function

  # :new when the database is not set up yet, or :ok. Records the check value when there is none. Raises Mismatch.
  def run!
    return :new unless set_up?
    raise Mismatch.new(*totals) unless right?

    record! unless stored == value
    :ok
  end

  # What taking the present key as the new one would cost, asked before anyone agrees to it: :new, :ok (it is the right one),
  # or its Cost. Changes nothing.
  def cost_of_new_key
    return :new unless set_up?

    return :ok if right?

    losses = ENCRYPTED.select(&:there?).filter_map do |kind|
      count = kind.kept ? unreadable(kind).size : kind.rows.size
      kind.loss.call(count) if count.positive?
    end
    reads, fails = totals
    Cost.new(losses:, reads:, fails:)
  end

  # How many alert destinations the present key cannot read: they are to be made again.
  def unreadable_destinations = set_up? ? ENCRYPTED.select { |kind| kind.kept && kind.there? }.sum { |kind| unreadable(kind).size } : 0

  # For a key that is lost for good, and never for one that is right: removes every second factor and every half-finished
  # set-up, also those that it can read when there are two keys, and takes the present key as the right one. Alert destinations stay,
  # with their names and rules, for a person to make again. The audit log gets an entry for each person and one for the key. Returns how many second factors it removed, or :new or :ok when there was nothing to do.
  def accept_new_key!
    return :new unless set_up?

    ApplicationRecord.transaction do
      connection.execute("LOCK TABLE #{SecondFactor.table_name} IN SHARE ROW EXCLUSIVE MODE") # nobody sets one up meanwhile
      next :ok if right?

      emails = Operator.where(id: SecondFactor.select(:operator_id)).pluck(:email)
      emails.each { |email| SecondFactors.reset!(email, source: SOURCE) }
      OperatorSession.update_all(SecondFactors::CLEARED_SESSION_STATE)
      record!
      Audit.record(actor: Audit::SYSTEM, action: Audit::Actions::SECOND_FACTOR_ENCRYPTION_KEY_REPLACED,
                   changes: { "second_factors_removed" => emails.size, "alert_destinations_unreadable" => unreadable_destinations.nonzero?, "source" => SOURCE }.compact)
      emails.size
    end
  end

  def set_up? = connection.table_exists?(TABLE) && connection.table_exists?(SecondFactor.table_name)

  def value
    key = Rails.configuration.active_record.encryption.primary_key
    OpenSSL::HMAC.hexdigest("SHA256", ActiveSupport::KeyGenerator.new(key, iterations: 65_536).generate_key("fleet-security encryption key check", 32), NAME)
  end

  def stored = connection.select_value(sql("SELECT value FROM #{TABLE} WHERE key = :name"))

  def record!
    connection.execute(sql("INSERT INTO #{TABLE} (key, value, created_at, updated_at) VALUES (:name, :value, now(), now()) " \
                           "ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at", value:))
  end

  def right?
    reads, fails = totals
    known = stored.present? && ActiveSupport::SecurityUtils.secure_compare(stored, value)
    return reads.positive? || stored.nil? || known if fails.zero?

    known && totals(ENCRYPTED.reject(&:kept)).last.zero?
  end

  # How many of the stored encrypted values the present key reads, and how many it does not.
  def totals(kinds = ENCRYPTED)
    kinds.select(&:there?).flat_map { |kind| kind.rows.flat_map { |row| kind.columns.select { |column| row.ciphertext_for(column).present? }.map { |column| readable?(row, column) } } }
         .partition(&:itself).map(&:size)
  end

  def unreadable(kind) = kind.rows.reject { |row| kind.columns.all? { |column| readable?(row, column) } }

  def readable?(row, column)
    row.public_send(column)
    true
  rescue ActiveRecord::Encryption::Errors::Base
    false
  end

  def sql(text, **values) = ApplicationRecord.sanitize_sql([ text, { name: NAME, **values } ])

  def connection = ApplicationRecord.connection

  private_class_method :set_up?, :value, :stored, :record!, :right?, :totals, :unreadable, :readable?, :sql, :connection
end
