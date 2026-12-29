# An operator's own named lists (UX-FLEET #542, FR-6.2): the page and its parameters as a query string, never a URL. Two of an
# operator's views on one page have neither the same name nor the same parameters.
class CreateSavedViews < ActiveRecord::Migration[8.1]
  def change
    create_table :saved_views do |t|
      t.references :operator, null: false, foreign_key: true, index: false
      t.string :page, null: false, limit: 32
      t.string :name, null: false, limit: 60
      t.string :query, null: false, limit: 2000
      t.timestamps
    end
    add_index :saved_views, "operator_id, page, lower(name)", unique: true, name: "index_saved_views_on_name"
    add_index :saved_views, %i[operator_id page query], unique: true
  end
end
