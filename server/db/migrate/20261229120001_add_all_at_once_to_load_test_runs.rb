# Load tests whose hosts all come at once, and agents that are as sporadic as real ones (LT-HERD).
class AddAllAtOnceToLoadTestRuns < ActiveRecord::Migration[8.1]
  def change
    change_table :load_test_runs, bulk: true do |t|
      t.bigint :seed # of the agents' random numbers; the tests before had none
      t.integer :caught_up_seconds # until every host was online and answered in time, when all came at once
    end
    remove_check_constraint :load_test_runs, "arrival IN ('gradual', 'offline')", name: "load_test_runs_arrival_valid"
    add_check_constraint :load_test_runs, "arrival IN ('gradual', 'offline', 'together')", name: "load_test_runs_arrival_valid"
    # The version before does not know such a test: it keeps its row, as one whose hosts came gradually.
    reversible { |to| to.down { execute "UPDATE load_test_runs SET arrival = 'gradual' WHERE arrival = 'together'" } }
  end
end
