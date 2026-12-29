# The Load test tab (FR-S.8, ADR 0039, mockups docs/mockups/load-test): turned off, not answering, or the settings for a test
# and the tests before. While a test is unfinished it leads to that test's page (LoadTestRunsController).
class LoadTestsController < ApplicationController
  PREVIOUS = 20

  before_action :load_state
  before_action :show_unfinished, only: :show

  def show
    @start = start_from_settings
  end

  # The line below the settings alone, asked for again when one changes: what the test needs, or why it cannot start.
  def need
    render partial: "load_tests/need", locals: { start: start_from_settings, check_in: @check_in }
  end

  def create
    @start = start_from_settings
    run = @on && @start.call(operator: current_operator)
    return redirect_to(load_test_run_path(run)) if run
    return redirect_to(load_test_path) if @start.refused.nil? || @start.refused == :not_ready

    render :show, status: :unprocessable_content
  rescue LoadTest::Start::BadSettings
    redirect_to load_test_path
  end

  private

  def load_state
    @on = Rails.configuration.x.load_test.on
    @check_in = LoadTestCheckIn.last_one if @on
    @previous = LoadTestRun.where(state: "finished").newest_first.limit(PREVIOUS).includes(:stopped_by) if @on
  end

  def show_unfinished
    run = LoadTestRun.unfinished.first if @on && @check_in&.answering?
    redirect_to load_test_run_path(run) if run
  end

  # "Other" takes its number from a field of its own.
  def start_from_settings
    settings = params.permit(:hosts, :other_hosts, :data, :minutes, :arrival).to_h.symbolize_keys.compact_blank
    other = settings.delete(:other_hosts)
    settings[:hosts] = other.to_s if settings[:hosts] == "other"
    settings.delete(:arrival) unless request.post? || LoadTest::Limits::ARRIVALS.include?(settings[:arrival]) # an address made up
    LoadTest::Start.new(@check_in, **settings)
  end
end
