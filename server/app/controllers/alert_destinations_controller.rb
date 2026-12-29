# Alert destinations (ALERT-UI #548, FR-6.5, ADR 0042; mockup alert-destinations.html): where alerts go. Adding, changing,
# pausing, resuming, deleting and replacing the secret each need the second factor (threat model W4). The check runs inside
# the change's own transaction (Alerts::Setup, confirm:), so nothing is written unless it passed there. Adding,
# changing and a new secret ask for a new code every time: the first two decide who receives the fleet's findings, the last
# hands out a key. A test only sends a fixed message to an address that was confirmed, so it needs none.
#
# A webhook's signing secret is rendered once, in the answer to the POST that made it, as a service credential's is
# (ServiceCredentialsController): no-store, out of Turbo's cache, never in the flash or a redirect. The URL is never shown
# again: only its host and port.
class AlertDestinationsController < ApplicationController
  include ConfirmsAlertChanges

  before_action :load_destination, except: %i[index new create]
  before_action :require_secret, only: %i[confirm_replace_secret replace_secret]

  rescue_from(ActiveRecord::RecordNotFound) { gone } # deleted while the request ran

  def index
    @destinations = AlertDestination.order(:name, :id).to_a
    @rules = AlertRule.group(:alert_destination_id).pluck(:alert_destination_id, Arel.sql("count(*)"), Arel.sql("count(paused_at)")).to_h { |id, *counts| [ id, counts ] }
    @last = AlertDelivery.where(attempts: 1..).select("DISTINCT ON (alert_destination_id) alert_deliveries.*")
                         .order(:alert_destination_id, last_attempt_at: :desc, id: :desc).index_by(&:alert_destination_id)
  end

  def new
    @form = { name: "", url: "", channel: "slack" }
  end

  def create
    @form = form_params.merge(channel: params[:channel].is_a?(String) ? params[:channel].first(16) : "webhook")
    issued = Alerts::Setup.create_destination!(**@form, actor: current_operator, confirm: second_factor("change_alert_destination", fresh: true))
    return refuse_code(:new) if issued == Alerts::Setup::UNCONFIRMED

    return show_secret(issued, created: true) if issued.secret

    redirect_to alert_destinations_path, notice: "Destination added: #{issued.record.name}. Send a test to see that it arrives."
  rescue Alerts::Setup::Invalid => e
    refuse(:new, e)
  end

  def edit
    @form = { name: @destination.name, url: "" }
  end

  def update
    @form = form_params
    changed = Alerts::Setup.update_destination!(@destination, **@form, actor: current_operator, confirm: second_factor("change_alert_destination", fresh: true))
    return refuse_code(:edit) if changed == Alerts::Setup::UNCONFIRMED

    redirect_to alert_destinations_path, notice: changed ? "Destination changed: #{@destination.name}." : "Nothing was different, so nothing was changed."
  rescue Alerts::Setup::Invalid => e
    refuse(:edit, e)
  end

  def test
    delivery = Alerts::Setup.test!(@destination, actor: current_operator)
    redirect_to alert_destinations_path, (delivery.state == "delivered" ? :notice : :alert) => helpers.alert_test_words(delivery)
  rescue Alerts::Setup::Invalid => e
    redirect_to alert_destinations_path, alert: helpers.alert_problem_words(e.problems.first)
  end

  def confirm_pause = render(:confirm)
  def confirm_resume = render(:confirm)
  def confirm_replace_secret = render(:confirm)

  def confirm_delete
    @used_by = @destination.alert_rules.order(:id).to_a
    render :confirm
  end

  def pause = toggle(false)

  def resume = toggle(true)

  def replace_secret
    issued = Alerts::Setup.replace_secret!(@destination, actor: current_operator, confirm: second_factor("change_alert_destination", fresh: true))
    issued == Alerts::Setup::UNCONFIRMED ? refuse_code(:confirm) : show_secret(issued, created: false)
  end

  def delete
    deleted = Alerts::Setup.delete_destination!(@destination, actor: current_operator, confirm: second_factor("change_alert_destination"))
    return refuse_code(:confirm) if deleted == Alerts::Setup::UNCONFIRMED

    redirect_to alert_destinations_path, notice: "Destination deleted: #{@destination.name}."
  rescue Alerts::Setup::Invalid # a rule sends to it: the page names it
    redirect_to delete_alert_destination_path(@destination)
  end

  private

  def load_destination
    @destination = AlertDestination.find_by(id: params[:id]) || gone
  end

  # Only a webhook is signed. The pages of the others do not link here.
  def require_secret
    redirect_to alert_destination_path(@destination), alert: "#{@destination.name} has no secret to replace." unless @destination.webhook?
  end

  def gone
    redirect_to alert_destinations_path, alert: "That destination does not exist any more."
    nil
  end

  def form_params
    text = ->(key, max) { params[key].is_a?(String) ? params[key].first(max) : "" }
    { name: text.(:name, AlertDestination::NAME_MAX * 2), url: text.(:webhook_url, Alerts::Webhook::URL_MAX + 1).strip }
  end

  def toggle(enabled)
    done = Alerts::Setup.enable!(@destination, enabled, actor: current_operator, confirm: second_factor("change_alert_destination"))
    return refuse_code(:confirm) if done == Alerts::Setup::UNCONFIRMED

    redirect_to alert_destinations_path, notice: "#{@destination.name} is #{enabled ? 'on' : 'paused'}."
  end

  def show_secret(issued, created:)
    response.headers["Cache-Control"] = "no-store"
    @issued = issued
    @created = created
    render :secret, status: (created ? :created : :ok)
  end

  def refuse(view, error)
    response.headers["Cache-Control"] = "no-store" # the form holds the URL that was typed
    @problems = error.problems
    render view, status: :unprocessable_content
  end
end
