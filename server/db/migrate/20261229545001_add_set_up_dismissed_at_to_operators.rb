# When an operator put the set-up steps away (UX-FIRSTRUN #545, FR-6.3); nothing until they do. The only thing the steps store: whether
# each is done is read from what it is about. It is read with every request, so this gives up after 3 s if it cannot have the lock.
class AddSetUpDismissedAtToOperators < ActiveRecord::Migration[8.1]
  def up
    execute "SET LOCAL lock_timeout = '3s'"
    add_column :operators, :set_up_dismissed_at, :datetime
  end

  def down
    execute "SET LOCAL lock_timeout = '3s'"
    remove_column :operators, :set_up_dismissed_at
  end
end
