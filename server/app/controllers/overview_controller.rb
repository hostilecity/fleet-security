# The overview, the dashboard's front page (UX-OVERVIEW #541, OVERVIEW-STRIP, FR-6.2; approved mockups docs/mockups/enterprise/overview.html
# and overview-strip*.html): read-only, from the summaries, the daily totals and the quick wins, in a fixed number of
# statements whatever the fleet's size, on a caught-up replica when one is configured (#198). Live, as the fleet pages.
#
# The fleet list was here before. A link with any of its parameters goes on to it, with them.
class OverviewController < ApplicationController
  before_action :send_to_the_list
  reads_from_replica only: %i[show]

  def show
    @overview = FleetOverview.new
    @data_freshness = DataFreshness.keep(DataFreshness.read) # the navigation says the same
    @deadlines = FleetDeadlines.new(now: @overview.now)
    @actions = FleetNextActions.new(overview: @overview, freshness: @data_freshness, deadlines: @deadlines)
    @activity = FleetActivity.new
    @awaiting_approval = OnboardingRequest.awaiting.count
    # A new server's set-up steps come first, and what is left of them stays on the overview (UX-FIRSTRUN #545).
    @first_run = FirstRun.for(current_operator, overview: @overview)
    render "first_runs/show" if @first_run && !@first_run.left?
  end

  private

  def send_to_the_list
    list = params.permit(*FleetList::PARAMS)
    redirect_to hosts_path(list), status: :moved_permanently if list.to_h.any?
  end
end
