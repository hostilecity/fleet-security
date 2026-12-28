# The Load test tab (FR-S.8, ADR 0039, mockups docs/mockups/load-test): turned off, ready, or not answering.
class LoadTestsController < ApplicationController
  def show
    @on = Rails.configuration.x.load_test.on
    @check_in = LoadTestCheckIn.last_one if @on
  end
end
