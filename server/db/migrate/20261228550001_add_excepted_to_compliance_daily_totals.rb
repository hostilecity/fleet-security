# The day's excepted failures by severity (CIS-EXCEPTIONS #550, ADR 0044), a part of critical to low, so a trend can show the
# pass rate with exceptions beside the one without. It arrives with the exceptions themselves, so 0 is true for every day
# stored before. PostgreSQL keeps the default once, so no row is rewritten; ComplianceDailyTotals always writes a value.
class AddExceptedToComplianceDailyTotals < ActiveRecord::Migration[8.1]
  def change
    %w[critical high medium low].each { |severity| add_column :compliance_daily_totals, :"excepted_#{severity}", :bigint, null: false, default: 0 }
  end
end
