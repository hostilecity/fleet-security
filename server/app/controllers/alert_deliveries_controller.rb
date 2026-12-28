# Alert deliveries (ALERT-UI #548, FR-6.5, ADR 0042; mockup alert-deliveries.html): what was sent, where, what became of it,
# and when it is tried next, with a button that sends it now or again (Alerts::Setup.resend!, audited).
class AlertDeliveriesController < ApplicationController
  before_action :load_delivery, only: %i[show resend]
  rescue_from(ActiveRecord::RecordNotFound) { gone } # deleted while the request ran

  def index
    @list = AlertDeliveryList.new(params)
    @destinations = AlertDestination.order(:name, :id).pluck(:name, :id)
  end

  def show; end

  def resend
    sent = Alerts::Setup.resend!(@delivery, actor: current_operator)
    if sent.kind == Alerts::TEST
      redirect_to alert_deliveries_path, (sent.state == "delivered" ? :notice : :alert) => helpers.alert_test_words(sent)
    else
      AlertDeliveryJob.perform_later # so it need not wait for the next minute's look
      redirect_to alert_deliveries_path, notice: "It goes to #{sent.alert_destination.name} within a minute."
    end
  rescue Alerts::Setup::Invalid => e
    redirect_to alert_deliveries_path, alert: helpers.alert_problem_words(e.problems.first)
  end

  private

  def load_delivery
    @delivery = AlertDelivery.includes(:alert_destination, :alert_rule, :sent_by_operator).find_by(id: params[:id]) || gone
  end

  def gone
    redirect_to alert_deliveries_path, alert: "That delivery is not kept any more."
    nil
  end
end
