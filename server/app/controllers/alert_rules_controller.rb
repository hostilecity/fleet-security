# Alert rules (ALERT-UI #548, FR-6.5, ADR 0042; mockups alerts.html and alert-rule.html): the list with the ready-made rules,
# a form to add or change one, pausing, and deleting. Alerts::Setup checks, writes and audits every change. A rule only picks
# from destinations that exist, so adding and changing one needs no second factor. Pausing and deleting one silences alerts, as
# pausing a destination does, so each has a page that asks for it (within the 5 minutes, without a new code).
class AlertRulesController < ApplicationController
  include ConfirmsAlertChanges

  before_action :load_rule, only: %i[edit update confirm_pause pause resume confirm_delete delete]
  rescue_from(ActiveRecord::RecordNotFound) { gone } # deleted while the request ran

  def index
    @rules = AlertRule.includes(:alert_destination).order(:id).to_a
    told = AlertDelivery.where(alert_rule_id: @rules.map(&:id))
    @last_sent = told.group(:alert_rule_id).maximum(:delivered_at)
    # The newest that arrived or did not, so a receiver that takes nothing never looks like a quiet fleet.
    tried = Arel.sql("coalesce(last_attempt_at, created_at) DESC")
    @newest = told.where("error IS NOT NULL OR state = 'delivered'").select("DISTINCT ON (alert_rule_id) id, alert_rule_id, state, error, last_attempt_at, created_at")
                  .order(:alert_rule_id, tried, id: :desc).index_by(&:alert_rule_id)
    @offers = AlertRuleForm.offers(@rules)
  end

  def new
    @form = AlertRuleForm.ready(params[:ready])
    load_choices
  end

  def create
    @form = AlertRuleForm.from(params)
    return send_test(:new) if params[:send_test]

    rule = Alerts::Setup.create_rule!(**@form.attributes, actor: current_operator)
    redirect_to alerts_path, notice: "Rule added: #{rule.name}. It sends what changes from now on."
  rescue Alerts::Setup::Invalid => e
    refuse(:new, e)
  end

  def edit
    @form = AlertRuleForm.of(@rule)
    load_choices
  end

  def update
    @form = AlertRuleForm.from(params)
    return send_test(:edit) if params[:send_test]

    changed = Alerts::Setup.update_rule!(@rule, **@form.attributes, actor: current_operator)
    redirect_to alerts_path, notice: changed ? "Rule changed: #{@rule.name}." : "Nothing was different, so nothing was changed."
  rescue Alerts::Setup::Invalid => e
    refuse(:edit, e)
  end

  def confirm_pause = render(:confirm)
  def confirm_delete = render(:confirm)

  def pause
    done = Alerts::Setup.enable!(@rule, false, actor: current_operator, confirm: second_factor("silence_alert_rule"))
    return refuse_code(:confirm) if done == Alerts::Setup::UNCONFIRMED

    redirect_to alert_rule_path(@rule), notice: "#{@rule.name} is paused."
  end

  def resume
    Alerts::Setup.enable!(@rule, true, actor: current_operator)
    redirect_to alert_rule_path(@rule), notice: "#{@rule.name} is on."
  end

  def delete
    deleted = Alerts::Setup.delete_rule!(@rule, actor: current_operator, confirm: second_factor("silence_alert_rule"))
    return refuse_code(:confirm) if deleted == Alerts::Setup::UNCONFIRMED

    redirect_to alerts_path, notice: "Rule deleted: #{@rule.name}."
  end

  private

  def load_rule
    @rule = AlertRule.includes(:alert_destination).find_by(id: params[:id]) || gone
  end

  def gone
    redirect_to alerts_path, alert: "That rule does not exist any more."
    nil
  end

  # A test to the destination chosen in the form. The form comes back as it was typed, with the result, and nothing is saved.
  def send_test(view)
    if @form.destination
      @test = Alerts::Setup.test!(@form.destination, actor: current_operator)
    else
      @problems = [ Alerts::Setup::Problem.new(field: :destination, message: "choose a destination") ]
    end
    load_choices
    render view, status: (@problems ? :unprocessable_content : :ok)
  end

  def refuse(view, error)
    @problems = error.problems
    load_choices
    render view, status: :unprocessable_content
  end

  def load_choices
    @destinations = AlertDestination.order(:name, :id).to_a
    tag = Arel.sql("unnest(hosts.tags)")
    @tags = Host.in_fleet.group(tag).order(tag).count
    @hosts = Host.in_fleet.count
    @counts = AlertKindCounts.new
  end
end
