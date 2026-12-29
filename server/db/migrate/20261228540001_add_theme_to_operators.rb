# The theme each operator chose for the dashboard (UX-DARK #540, FR-6.1): light, dark, or their system's, which is what everyone
# has until they choose (owner decision 2026-12-27). A constant default rewrites no row, and the table is small. It is read with
# every request, so this gives up after 3 s if it cannot have the lock.
class AddThemeToOperators < ActiveRecord::Migration[8.1]
  def up
    execute "SET LOCAL lock_timeout = '3s'"
    add_column :operators, :theme, :string, limit: 8, null: false, default: "system"
    add_check_constraint :operators, "theme IN ('system', 'light', 'dark')", name: "operators_theme_valid"
  end

  def down
    execute "SET LOCAL lock_timeout = '3s'"
    remove_column :operators, :theme
  end
end
