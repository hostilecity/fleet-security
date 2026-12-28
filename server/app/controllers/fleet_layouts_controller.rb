# The fleet list's row height and columns (UX-FLEET #542, FR-6.2), remembered for the operator who chose them. Goes back to the list it
# was sent from, with its filters, sort and page.
class FleetLayoutsController < ApplicationController
  def update
    FleetLayout.update!(current_operator, density: params[:density].presence&.to_s, columns: (Array(params[:columns]).map(&:to_s) if params.key?(:columns)))
    list = FleetList.parse(params[:query])
    redirect_to hosts_path(FleetList.new(list).list_params.merge(KeysetPage.cursor(list), { view: list[:view] }.compact)), status: :see_other
  end
end
