# UX-OVERVIEW (#541): the advisories of the last day, for the overview's "Since yesterday". About 60,000 rows, so it is built in place.
class IndexAdvisoriesOnCreatedAt < ActiveRecord::Migration[8.1]
  def change
    add_index :advisories, :created_at
  end
end
