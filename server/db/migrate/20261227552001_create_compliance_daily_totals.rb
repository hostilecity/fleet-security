# The fleet's daily compliance totals (CIS-TREND #552, FR-6.7): per UTC day and distribution, the active hosts evaluated
# and not evaluated, the passing, failing and not readable results, the failures by severity, and whether a rule change
# reached the distribution since the day before. Written once a day by ComplianceDailyTotals from the hosts' summaries,
# for every distribution the fleet views offer (FleetDistributions.values), a distribution with no host included, so a
# day with no row was missed. Kept FLEET_DAILY_TOTALS_DAYS (400) days. Not partitioned: a few rows a day, whatever the
# fleet size (ADR 0027 partitions the history that grows with hosts).
#
# An empty table: nothing to fill, since past days cannot be known.
class CreateComplianceDailyTotals < ActiveRecord::Migration[8.1]
  def change
    create_table :compliance_daily_totals, primary_key: %i[day distribution] do |t|
      t.date :day, null: false
      t.string :distribution, limit: 64, null: false # as in the fleet views' filter: "debian-13", "not_in_profile", ...
      t.datetime :taken_at, null: false
      t.integer :hosts_evaluated, null: false
      t.integer :hosts_not_evaluated, null: false
      %w[passed failed not_readable].each { |result| t.bigint result, null: false }
      %w[critical high medium low].each { |severity| t.bigint severity, null: false } # failures
      t.boolean :rules_changed, null: false
    end
  end
end
