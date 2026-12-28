# EXPORT-CSV (#556, FR-6.7, ADR 0047): files an operator asked for, kept for a day. export_chunks holds each file as the slices of
# one gzip stream.
class CreateExports < ActiveRecord::Migration[8.1]
  def change
    create_table :exports do |t|
      t.references :operator, null: false, foreign_key: { on_delete: :cascade }
      t.string :kind, limit: 32, null: false
      t.string :file_format, limit: 8, null: false
      t.jsonb :filters, null: false, default: {}
      t.text :title, null: false
      t.jsonb :conditions, null: false, default: [] # what narrows it beyond the title, in words
      t.string :file_stem, limit: 160, null: false
      t.string :state, limit: 16, null: false, default: "queued"
      t.string :failure, limit: 32
      t.jsonb :position # where the next batch starts
      t.jsonb :gaps, null: false, default: {}
      t.string :job_id, limit: 36 # the job that writes it, or will
      t.integer :resumes, null: false, default: 0 # after a lost job, since it last moved
      t.bigint :expected_rows
      t.integer :chunk_count, null: false, default: 0
      t.bigint :row_count, null: false, default: 0 # of what the file is about
      t.bigint :host_row_count, null: false, default: 0 # beside them: hosts of which not all is known
      t.bigint :text_size, null: false, default: 0
      t.bigint :byte_size, null: false, default: 0
      t.bigint :checksum, null: false, default: 0 # CRC-32 of the text
      t.datetime :started_at
      t.datetime :finished_at
      t.datetime :expires_at
      t.timestamps
      t.index :expires_at
      t.index :updated_at, where: "state IN ('queued', 'running')", name: "index_exports_unfinished"
      t.check_constraint "state IN ('queued', 'running', 'done', 'failed')", name: "exports_state_known"
      t.check_constraint "(state IN ('done', 'failed')) = (expires_at IS NOT NULL)", name: "exports_finished_expire"
      t.check_constraint "(state = 'failed') = (failure IS NOT NULL)", name: "exports_failure_said"
    end

    create_table :export_chunks, primary_key: %i[export_id number] do |t|
      t.bigint :export_id, null: false
      t.integer :number, null: false
      t.binary :data, null: false
      t.foreign_key :exports, on_delete: :cascade
    end
  end
end
