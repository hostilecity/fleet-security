# Settings: Deadlines (SLA-POLICY #551, FR-6.8, ADR 0051; approved mockups docs/mockups/enterprise/deadlines*.html): the days in which a
# finding with a fix has to be fixed, and what is overdue by them. There are none until an operator saves them here (or on the command
# line). Longer days, or none, make overdue work disappear, so every change needs the second factor, as the task limits do.
# Deadlines checks, writes and audits each.
class DeadlinePoliciesController < ApplicationController
  before_action :redraw, only: :update, if: -> { params.key?(:add) || params.key?(:remove) }
  require_second_factor "change_deadlines", only: %i[update turn_off]

  def show
    @form = DeadlineForm.of(DeadlinePolicy.current)
    load_page
  end

  def update
    @form = DeadlineForm.from(params)
    @error = "Give the days for at least one finding." if @form.given_days.empty? && @form.given_tag_days.empty?
    return refuse if @error || @form.problems.any?

    changed = Deadlines.set_policy!(days: @form.given_days, tag_days: @form.given_tag_days, actor: current_operator, replacing: seen)
    redirect_to deadline_policy_path, notice: changed ? "Deadlines saved." : "Nothing was different, so nothing was changed."
  rescue Deadlines::Invalid => e
    @error = "#{e.message.upcase_first}."
    refuse
  rescue Deadlines::Changed
    show_newer
  end

  def confirm_turn_off
    @seen = DeadlinePolicy.current&.id or redirect_to(deadline_policy_path)
  end

  def turn_off
    Deadlines.turn_off!(actor: current_operator, replacing: seen)
    redirect_to deadline_policy_path, notice: "Deadlines are off."
  rescue Deadlines::Changed
    show_newer
  end

  private

  # The form's other buttons: adds the column of a tag or takes one away, with everything else as it was typed, instead of the action.
  # Saves nothing.
  def redraw
    @added = params[:add].presence
    @form = DeadlineForm.from(params)
    @form = @added ? @form.with_tag(@added) : @form.without_tag(params[:remove])
    load_page
    render :show
  end

  # The newest policy when the form was drawn, nil for none: another operator's change since is never overwritten unseen.
  def seen = params[:policy].to_s.presence&.to_i

  # Instead of what was typed.
  def show_newer
    params.delete(:policy)
    @form = DeadlineForm.of(DeadlinePolicy.current)
    @newer = true
    load_page
    render :show, status: :conflict
  end

  def load_page
    @seen = params.key?(:policy) ? seen : DeadlinePolicy.newest&.id
    @deadlines = FleetDeadlines.new
    @set_by = @deadlines.policy&.created_by
    @tags = FleetList.tags - @form.tags if @form.tags.size < DeadlinePolicy::MAX_TAGS
  end

  def refuse
    @refused = true
    load_page
    render :show, status: :unprocessable_content
  end

  # The same page again, with what was typed.
  def second_factor_refused(result)
    response.headers["Cache-Control"] = "no-store"
    status = result.status == :locked ? :too_many_requests : :forbidden
    @seen = seen
    return render(:confirm_turn_off, status:) if action_name == "turn_off"

    @form = DeadlineForm.from(params)
    load_page
    render :show, status:
  end
end
