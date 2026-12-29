# How far a larger load test got (#660): the most hosts online at once, and what was busy all the time when it fell behind.
class AddMostOnlineToLoadTestRuns < ActiveRecord::Migration[8.1]
  def change
    change_table :load_test_runs, bulk: true do |t|
      t.integer :highest_online
      t.string :gave_out # web: its web processes, cores: all that the test may use; nothing when neither was seen
    end
    add_check_constraint :load_test_runs, "gave_out IN ('web', 'cores')", name: "load_test_runs_gave_out_valid"
  end
end
