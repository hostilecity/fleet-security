# What a load test measured (LT-AGENTS, #607): the last minute's numbers, and what stays for its summary.
class AddNumbersToLoadTestRuns < ActiveRecord::Migration[8.1]
  def change
    change_table :load_test_runs, bulk: true do |t|
      t.integer :hosts_online
      t.float :requests_due # a second, over the last minute
      t.float :requests_answered
      t.integer :response_ms # 95% of the answers came within it, counted from when each request was due
      t.datetime :all_online_at # the first time that every host was
      t.integer :lowest_online # the fewest since then
      t.boolean :fell_behind, null: false, default: false # under 99% answered in time, in some minute after that
      t.boolean :own_limit, null: false, default: false # the simulated agents could not send on time
    end
  end
end
