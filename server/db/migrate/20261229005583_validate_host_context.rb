# Validates 20261229005582's checks outside a transaction (ASSET-CONTEXT #558): VALIDATE CONSTRAINT takes SHARE UPDATE
# EXCLUSIVE, so heartbeats and pages keep reading and writing hosts while it scans.
class ValidateHostContext < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  def up = %w[hosts_owner_valid hosts_environment_valid hosts_criticality_valid].each { |name| validate_check_constraint :hosts, name: }

  def down; end
end
