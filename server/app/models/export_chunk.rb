# A slice of an export's file (Export, ADR 0047), numbered from 0. Never read more than one at a time.
class ExportChunk < ApplicationRecord
  self.primary_key = %i[export_id number]

  belongs_to :export
end
