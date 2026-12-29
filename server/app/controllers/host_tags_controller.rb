# Tags on several hosts at once (UX-FLEET #542): the page the fleet list's Edit tags opens with the ticked rows (a GET that changes
# nothing), and the CSRF-protected POST that changes them, with the same authorization as a host's own form (HostTagChange).
class HostTagsController < ApplicationController
  before_action :load_change

  def edit; end

  def update
    changed = @change.save(actor: current_operator)
    return render :edit, status: :unprocessable_content if changed.nil?

    same = @change.hosts.size - changed
    words = changed.zero? ? "No tags changed: every host already had them so." : "Tags changed on #{helpers.pluralize(changed, 'host')}#{"; #{same} already had them so" if same.positive?}."
    redirect_to back_path, notice: words
  end

  private

  # The list's own boxes name their field as a task's request does, and those for the bulk retire as that page does.
  def load_change
    target = params[:target]
    ids = HostTagChange.host_ids(params[:host_ids] || (target[:host_ids] if target.is_a?(ActionController::Parameters)))
    return redirect_to back_path, alert: "Select at most #{HostTagChange::MAX_HOSTS} hosts at a time. Nothing was changed." if ids.size > HostTagChange::MAX_HOSTS

    @change = HostTagChange.new(host_ids: ids, add: params[:add], remove: params[:remove])
    @list = back_params.to_query
    redirect_to back_path, alert: "Select at least one host." if @change.hosts.empty?
  end

  def back_params = FleetList.new(FleetList.parse(params[:list])).list_params
  def back_path = hosts_path(back_params)
end
