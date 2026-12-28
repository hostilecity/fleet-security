# Whether FLEET_ENCRYPTION_KEY is the key this database's second factors were made with (FR-6.15, ADR 0049 section 6; threat
# model J8). With another key everything starts, and every second factor silently stops working. ops/compose/fleet asks
# before it starts the server (bin/rails encryption:check). The boot does not, so other deployments are as before.
#
# The database keeps a check value: an HMAC under a key derived from the encryption key for this alone. It tells nothing
# about the encryption key or the keys derived for second factors, and is one more value of the kind recovery codes already
# are. It lives in Rails' own key-value table, which every dump holds, so a restored backup is checked too. A database that
# has second factors but no check value yet is judged by whether they can be read. If every stored secret can be read, that also
# outweighs a check value that differs: it is the proof itself. If only some can, they are of two keys, and neither is right.
module EncryptionKeyCheck
  class Mismatch < StandardError
    def initialize(reads, fails)
      super(reads.zero? ? "it is not the one that this database's second factors were made with" :
                          "it reads #{reads} of the stored second-factor secrets and cannot read #{fails}, so they were made with two keys")
    end
  end

  NAME = "fleet_encryption_key_check".freeze
  TABLE = "ar_internal_metadata".freeze
  SOURCE = "bin/rails encryption:check NEW_KEY=1 on the server".freeze

  module_function

  # :new when the database is not set up yet, or :ok. Records the check value when there is none. Raises Mismatch.
  def run!
    return :new unless set_up?
    raise Mismatch.new(*readable) unless right?

    record! unless stored == value
    :ok
  end

  # What taking the present key as the new one would cost, asked before anyone agrees to it: :new, :ok (it is the right one),
  # or how many second factors would go, and how many stored secrets it reads and does not read. Changes nothing.
  def cost_of_new_key
    return :new unless set_up?

    right? ? :ok : [ SecondFactor.count, *readable ]
  end

  # For a key that is lost for good, and never for one that is right: removes every second factor and every half-finished
  # set-up, also those that it can read when there are two keys, and takes the present key as the right one. The audit log gets an entry for each
  # person and one for the key. Returns how many second factors it removed, or :new or :ok when there was nothing to do.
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
                   changes: { "second_factors_removed" => emails.size, "source" => SOURCE })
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
    reads, fails = readable
    fails.zero? && (reads.positive? || stored.nil? || ActiveSupport::SecurityUtils.secure_compare(stored, value))
  end

  # How many of the stored encrypted values the present key reads, and how many it does not: every second factor, and the
  # set-ups that are half done.
  def readable
    secrets = SecondFactor.select(:id, :secret).map { |factor| -> { factor.secret } } +
              OperatorSession.where.not(pending_second_factor_secret: nil).select(:id, :pending_second_factor_secret).map { |session| -> { session.pending_second_factor_secret } }
    secrets.partition { |secret| readable?(secret) }.map(&:size)
  end

  def readable?(secret)
    secret.call
    true
  rescue ActiveRecord::Encryption::Errors::Base
    false
  end

  def sql(text, **values) = ApplicationRecord.sanitize_sql([ text, { name: NAME, **values } ])

  def connection = ApplicationRecord.connection

  private_class_method :set_up?, :value, :stored, :record!, :right?, :readable, :readable?, :sql, :connection
end
