# API-FINDINGS (ADR 0041, extends ADR 0033): the scopes findings:read and packages:read. The database's list of scopes is a
# check, so it is replaced by one that has them, in one transaction. No credential gains a scope. service_credentials holds
# a few rows, so the check is validated at once; it gives up after 3 s if it cannot have the lock.
class AddReadScopesToServiceCredentials < ActiveRecord::Migration[8.1]
  NAME = "service_credentials_scopes_valid".freeze
  BEFORE = %w[hosts:preregister hosts:read compliance:read hosts:reenroll hosts:retire].freeze
  AFTER = %w[hosts:preregister hosts:read compliance:read findings:read packages:read hosts:reenroll hosts:retire].freeze

  def up = replace(AFTER)

  # Refused by the check while a credential has one of the new scopes: revoking does not remove it from the row, so such a
  # server keeps the newer check, which the older code does not mind.
  def down = replace(BEFORE)

  private

  def replace(scopes)
    execute "SET LOCAL lock_timeout = '3s'"
    remove_check_constraint :service_credentials, name: NAME
    add_check_constraint :service_credentials, "cardinality(scopes) > 0 AND scopes <@ ARRAY[#{scopes.map { |s| "'#{s}'" }.join(', ')}]::varchar[]", name: NAME
  end
end
