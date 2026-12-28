# The last check-in of the load test's container (FR-S.8, ADR 0039): one row, which the Load test tab reads.
class CreateLoadTestCheckIns < ActiveRecord::Migration[8.1]
  def change
    create_table :load_test_check_ins do |t|
      t.jsonb :report, null: false
      t.datetime :received_at, null: false
      t.check_constraint "id = 1", name: "load_test_check_ins_one_row"
    end
  end
end
