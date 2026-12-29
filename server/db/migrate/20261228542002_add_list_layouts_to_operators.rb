# How each operator wants a list drawn (UX-FLEET #542): { "hosts" => { "density" => "compact", "columns" => ["exposure", ...] } }. On the
# operator's own row, which every page reads already, so it adds no statement.
class AddListLayoutsToOperators < ActiveRecord::Migration[8.1]
  def change
    add_column :operators, :list_layouts, :jsonb, null: false, default: {}
    add_check_constraint :operators, "jsonb_typeof(list_layouts) = 'object'", name: "operators_list_layouts_object"
  end
end
