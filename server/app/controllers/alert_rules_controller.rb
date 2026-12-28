# Alert rules (ALERT-UI #548, FR-6.5, ADR 0042; mockups alerts.html and alert-rule.html): the list with the ready-made rules,
# a form to add or change one, pausing, and deleting. Alerts::Setup checks, writes and audits every change. A rule only picks
# from destinations that exist, so it needs no second factor: adding and changing those does (AlertDestinationsController).
class AlertRulesController < ApplicationController
  before_action :load_rule, only: %i[edit update pause resume confirm_delete delete]

  def index
    @rules = AlertRule.includes(:alert_destination).order(:id).to_a
    @last_sent = AlertDelivery.where(alert_rule_id: @rules.map(&:id)).group(:alert_rule_id).maximum(:delivered_at)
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

  def pause = toggle(false)

  def resume = toggle(true)

  def confirm_delete; end

  def delete
    Alerts::Setup.delete_rule!(@rule, actor: current_operator)
    redirect_to alerts_path, notice: "Rule deleted: #{@rule.name}."
  end

  private

  def load_rule
    @rule = AlertRule.includes(:alert_destination).find_by(id: params[:id])
    redirect_to alerts_path, alert: "That rule does not exist any more." unless @rule
  end

  def toggle(enabled)
    Alerts::Setup.enable!(@rule, enabled, actor: current_operator)
    redirect_to alert_rule_path(@rule), notice: "#{@rule.name} is #{enabled ? 'on' : 'paused'}."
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
