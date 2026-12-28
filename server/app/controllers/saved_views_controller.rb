# An operator's own views of the fleet list (UX-FLEET #542, FR-6.2): save, rename and delete, from the list's tabs. Another operator's
# view is not found. A refused change comes back as a page with the reason.
class SavedViewsController < ApplicationController
  before_action :load_view, only: %i[update destroy]

  def create
    @view = SavedView.save_for(current_operator, page: FleetLayout::PAGE, name: params[:name], query: params[:query])
    return redirect_to hosts_path(@view.params), notice: "View “#{@view.name}” saved." if @view.persisted?

    render :new, status: :unprocessable_content
  end

  def update
    return redirect_to hosts_path(@view.params), notice: "View renamed to “#{@view.name}”." if @view.update(name: params[:name].to_s)

    render :edit, status: :unprocessable_content
  end

  def destroy
    @view.destroy!
    redirect_to hosts_path, notice: "View “#{@view.name}” deleted."
  end

  private

  def load_view = @view = current_operator.saved_views.where(page: FleetLayout::PAGE).find(params[:id])
end
