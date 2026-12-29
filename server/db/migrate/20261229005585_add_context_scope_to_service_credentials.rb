# ASSET-CONTEXT (#558, extends ADR 0033): the scope hosts:context. The database's list of scopes is a check, so it is
# replaced by one that has it, in one transaction. No credential gains the scope. service_credentials holds a few rows, so
# the check is validated at once; it gives up after 3 s if it cannot have the lock.
#
# The new list is the one in force plus AFTER, not AFTER alone: a scope that an earlier migration added, which this file
# does not know, stays. It does not hold the other way round: the migrations of #553, #580 and #570 write their whole list,
# without this scope, so one of them running after this takes it away, or fails when a credential has it. So this must run
# after all three: its number is above theirs, and its pull request reaches a server after theirs. Rolling back takes
# away hosts:context and nothing else.
class AddContextScopeToServiceCredentials < ActiveRecord::Migration[8.1]
  NAME = "service_credentials_scopes_valid".freeze
  SCOPE = "hosts:context".freeze
  AFTER = %w[hosts:preregister hosts:read hosts:context compliance:read findings:read packages:read metrics:read sbom:read hosts:reenroll hosts:retire].freeze

  def up = replace(AFTER | in_force)

  # Refused by the check while a credential has the new scope: revoking does not remove it from the row, so such a server
  # keeps the newer check, which the older code does not mind.
  def down = replace(in_force - [ SCOPE ])

  private

  def in_force
    definition = select_value("SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = #{quote(NAME)} AND conrelid = 'service_credentials'::regclass")
    definition.to_s.scan(/'([a-z_-]+:[a-z_-]+)'/).flatten
  end

  def replace(scopes)
    execute "SET LOCAL lock_timeout = '3s'"
    remove_check_constraint :service_credentials, name: NAME
    add_check_constraint :service_credentials, "cardinality(scopes) > 0 AND scopes <@ ARRAY[#{scopes.map { |s| quote(s) }.join(', ')}]::varchar[]", name: NAME
  end
end
