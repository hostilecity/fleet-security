# ASSET-CONTEXT (#558, FR-6.8): what operators say a host is for: its owner, environment, criticality and whether it is
# reachable from the internet. NULL is not set, for every existing host and by default: never low, never "not reachable".
#
# ACCESS EXCLUSIVE on hosts, which every heartbeat locks a row of, is held for this short transaction only and given up if
# not granted within 3 s. Nullable columns without a default rewrite no row, and the checks are added NOT VALID, so none is
# read either; 20261229005583 validates them. AssetContext has the same rules, with words. "not set" is refused as a value:
# the lists' filters use it for a host with none.
#
# Version 5 of host_compliance_summaries_sync copies the four to the summaries, and version 9 of
# host_compliance_summaries_changed syncs a host when one changes. Replacing a function locks no table.
#
# Roll back 20261229005581 with it: this one alone leaves the summaries' copies as they were (docs/operations/upgrades.md).
class AddContextToHosts < ActiveRecord::Migration[8.1]
  FUNCTIONS = { host_compliance_summaries_sync: [ 5, 4 ], host_compliance_summaries_changed: [ 9, 8 ] }.freeze
  CHECKS = {
    "hosts_owner_valid" => "owner <> '' AND owner !~* '^not[ _-]set$'",
    "hosts_environment_valid" => "environment ~ '^[a-z0-9][a-z0-9_-]{0,31}$' AND environment !~ '^not[_-]set$'",
    "hosts_criticality_valid" => "criticality IN ('low', 'normal', 'high', 'critical')"
  }.freeze

  def up
    execute "SET LOCAL lock_timeout = '3s'"
    change_table :hosts, bulk: true do |t|
      t.string :owner, limit: 100
      t.string :environment, limit: 32
      t.string :criticality, limit: 8
      t.boolean :internet_exposed
    end
    CHECKS.each { |name, expression| add_check_constraint :hosts, expression, name:, validate: false }
    FUNCTIONS.each { |name, (version, _)| execute function_sql(name, version) }
  end

  def down
    execute "SET LOCAL lock_timeout = '3s'"
    FUNCTIONS.each { |name, (_, version)| execute function_sql(name, version) }
    remove_columns :hosts, :owner, :environment, :criticality, :internet_exposed # and their checks
  end

  private

  def function_sql(name, version) = Rails.root.join("db/functions/#{name}_v#{format('%02d', version)}.sql").read
end
