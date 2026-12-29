# One load test (FR-S.8, mockups docs/mockups/load-test): being set up, running or stopping, and how it ended. Its figures
# refresh by themselves in a frame of their own, which does not count as the operator's activity.
class LoadTestRunsController < ApplicationController
  before_action :find_run

  def show; end

  def progress
    render partial: "load_test_runs/progress", locals: { run: @run, check_in: @check_in, was: params[:was].to_s }
  end

  # No second factor and no confirmation page: it reaches no real host, and stopping must be quick.
  def stop
    @run.with_lock { @run.stop!("operator", by: current_operator) }
    redirect_to load_test_run_path(@run)
  end

  private

  def find_run
    @run = LoadTestRun.find(params[:id])
    @check_in = LoadTestCheckIn.last_one
  end

  def records_activity? = action_name != "progress"
end
