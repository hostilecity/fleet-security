# OPS-METRICS (#580, ADR 0045, extends ADR 0033): the scope metrics:read, for GET /metrics. As
# 20261227553003_add_read_scopes_to_service_credentials: the check is replaced in one transaction, no credential gains a
# scope, and it gives up after 3 s if it cannot have the lock.
class AddMetricsScopeToServiceCredentials < ActiveRecord::Migration[8.1]
  NAME = "service_credentials_scopes_valid".freeze
  BEFORE = %w[hosts:preregister hosts:read compliance:read findings:read packages:read hosts:reenroll hosts:retire].freeze
  AFTER = %w[hosts:preregister hosts:read compliance:read findings:read packages:read metrics:read hosts:reenroll hosts:retire].freeze

  def up = replace(AFTER)

  # Refused by the check while a credential has the new scope, a revoked one included: such a server keeps the newer check,
  # which the older code does not mind.
  def down = replace(BEFORE)

  private

  def replace(scopes)
    execute "SET LOCAL lock_timeout = '3s'"
    remove_check_constraint :service_credentials, name: NAME
    add_check_constraint :service_credentials, "cardinality(scopes) > 0 AND scopes <@ ARRAY[#{scopes.map { |s| "'#{s}'" }.join(', ')}]::varchar[]", name: NAME
  end
end
