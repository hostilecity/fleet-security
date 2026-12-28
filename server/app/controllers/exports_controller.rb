# An operator's exports (EXPORT-CSV #556, FR-6.7, ADR 0047): asked for with a POST from the page that shows the data, listed with how far
# each is, and downloaded. Everything here is the signed-in operator's own: another's export is not found.
#
# - progress: the list alone, in a frame that asks for itself again while an export is unfinished. That does not count as
#   the operator's activity, so an open tab cannot keep a session alive.
# - download: the file's slices as they are stored, one at a time. They are gzip, which every browser undoes as it saves the
#   file; a client that does not take gzip gets the text.
class ExportsController < ApplicationController
  def index
    load_exports
  end

  def progress
    load_exports
    render partial: "exports/list", locals: { exports: @exports, tick: params[:tick].to_s.match?(/\A\d{1,2}\z/) ? params[:tick].to_i : 0 }
  end

  def create
    kind, file_format = params[:kind].to_s, params[:file_format].to_s
    return head(:unprocessable_content) unless Exports::KINDS.key?(kind) && Export::FORMATS.key?(file_format)

    filters = params[:filters].respond_to?(:permit) ? params[:filters].permit(*Exports::KINDS.fetch(kind).filters) : {}
    Exports.request!(kind:, file_format:, filters: filters.to_h, operator: current_operator)
    redirect_to exports_path, status: :see_other
  rescue Exports::Busy
    redirect_to exports_path, status: :see_other, alert: "#{Exports::MAX_UNFINISHED} exports are still being made. Wait for one of them to finish."
  end

  def download
    export = Export.kept.where(operator: current_operator).find(params[:id])
    return redirect_to(exports_path, alert: "There is no file to download. Export it again.") unless export.file?

    Export.transaction { Audit.record(actor: current_operator, action: Audit::Actions::EXPORT_DOWNLOADED, target: export, changes: { "export" => export.title, "rows" => export.row_count }) }
    file = Exports::Download.new(export, gzip: takes_gzip?)
    response.headers.merge!(file.headers)
    self.response_body = file
  end

  private

  def takes_gzip? = Rack::Utils.select_best_encoding(%w[gzip identity], Rack::Utils.q_values(request.get_header("HTTP_ACCEPT_ENCODING"))) == "gzip"

  def records_activity? = action_name != "progress"

  def load_exports
    @exports = Export.kept.where(operator: current_operator).order(id: :desc).to_a
  end
end
