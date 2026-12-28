# Whether FLEET_ENCRYPTION_KEY is the key this database's second factors were made with (FR-6.15, ADR 0049 section 6; threat
# model J8). With another key everything starts, and every second factor silently stops working. ops/compose/fleet asks
# before it starts the server (bin/rails encryption:check). The boot does not, so other deployments are as before.
#
# The database keeps a check value: an HMAC under a key derived from the encryption key for this alone. It tells nothing
# about the encryption key or the keys derived for second factors, and is one more value of the kind recovery codes already
# are. It lives in Rails' own key-value table, which every dump holds, so a restored backup is checked too. A database that
# has second factors but no check value yet is judged by whether one of them can be read.
module EncryptionKeyCheck
  class Mismatch < StandardError; end

  NAME = "fleet_encryption_key_check".freeze
  TABLE = "ar_internal_metadata".freeze

  module_function

  # :new when the database is not set up yet, or :ok. Records the check value when there is none. Raises Mismatch.
  def run!
    return :new unless set_up?

    unless stored
      raise Mismatch unless readable?
      record!(value)
    end
    raise Mismatch unless ActiveSupport::SecurityUtils.secure_compare(stored, value)

    :ok
  end

  # For a key that is lost for good: removes every second factor, which nothing can read any more, each with an audit entry,
  # and takes the present key as the right one. Returns how many it removed.
  def accept_new_key!
    return 0 unless set_up?

    ApplicationRecord.transaction do
      emails = Operator.where(id: SecondFactor.select(:operator_id)).pluck(:email)
      emails.each { |email| SecondFactors.reset!(email) }
      connection.delete(sql("DELETE FROM #{TABLE} WHERE key = :name"))
      record!(value)
      emails.size
    end
  end

  def set_up? = connection.table_exists?(TABLE) && connection.table_exists?(SecondFactor.table_name)

  def value
    key = Rails.configuration.active_record.encryption.primary_key
    OpenSSL::HMAC.hexdigest("SHA256", ActiveSupport::KeyGenerator.new(key, iterations: 65_536).generate_key("fleet-security encryption key check", 32), NAME)
  end

  def stored = connection.select_value(sql("SELECT value FROM #{TABLE} WHERE key = :name"))

  def record!(value)
    connection.execute(sql("INSERT INTO #{TABLE} (key, value, created_at, updated_at) VALUES (:name, :value, now(), now()) ON CONFLICT (key) DO NOTHING", value:))
  end

  def readable?
    SecondFactor.order(:id).first&.secret
    true
  rescue ActiveRecord::Encryption::Errors::Base
    false
  end

  def sql(text, **values) = ApplicationRecord.sanitize_sql([ text, { name: NAME, **values } ])

  def connection = ApplicationRecord.connection

  private_class_method :set_up?, :value, :stored, :record!, :readable?, :sql, :connection
end
