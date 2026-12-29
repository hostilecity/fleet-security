# What a load test measured (LT-AGENTS, #607): the last minute's numbers, and what stays for its summary.
class AddNumbersToLoadTestRuns < ActiveRecord::Migration[8.1]
  def change
    change_table :load_test_runs, bulk: true do |t|
      t.integer :hosts_online
      t.float :requests_due # a second, over the last minute
      t.float :requests_answered
      t.integer :response_ms # 95% of the answers came within it, counted from when each request was due
      t.datetime :online_due_at # when every host should be online
      t.datetime :all_online_at # the first time that every host was
      t.integer :lowest_online # the fewest since then
      t.datetime :measured_since # the first and the last time since then with numbers, without a break between
      t.datetime :measured_at
      t.boolean :fell_behind, null: false, default: false # under 99% answered in time, in some minute after all were or should have been online
      t.boolean :own_limit, null: false, default: false # the simulated agents could not send on time
    end
    # The tests before had no agents. A new one has, unless it says otherwise.
    add_column :load_test_runs, :arrival, :string, null: false, default: "offline"
    change_column_default :load_test_runs, :arrival, from: "offline", to: "gradual"
    add_check_constraint :load_test_runs, "arrival IN ('gradual', 'offline')", name: "load_test_runs_arrival_valid"
  end
end
