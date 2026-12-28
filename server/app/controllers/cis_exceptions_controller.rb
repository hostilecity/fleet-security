# Exceptions to CIS-aligned checks (CIS-EXCEPTIONS #550, FR-6.6, FR-S.3, ADR 0044; approved mockups exceptions.html and
# exception-new.html): the list, a form to add one, and a page to change, renew or end one. CisExceptions does every write,
# checks it again under its locks and audits it with the operator. A refused POST draws the form again with every problem in
# place and nothing saved. Any signed-in operator may; past 10 in 15 minutes it takes a code, asked for only then.
class CisExceptionsController < ApplicationController
  before_action :load_exception, only: %i[edit update end_exception]

  def index
    @list = CisExceptionList.new(params.permit(:view, :rule, :after, :before))
  end

  def new
    @form = CisExceptionForm.new(form_params)
    load_form
  end

  # What the form's choices would cover, for the parts of the page that change with them.
  def effect
    @form = CisExceptionForm.new(params.permit(:rule, :to, :tag, :host, :host_id))
    render formats: :turbo_stream
  end

  def create
    @form = CisExceptionForm.new(form_params)
    @errors = { rule: ("Choose a check." unless @form.rule), target: @form.host_problem }.compact
    return refuse(:new) if @errors.any? || !second_factor(new_one: true)

    finish(CisExceptions.record!(rule: @form.rule, actor: current_operator, params: @form.record_params, stepped_up: stepped_up?), :new) do |exception|
      "Exception added for #{exception.target_words}."
    end
  end

  def edit
    @form = { reason: @exception.reason, expires_on: @exception.expires_on.iso8601 }
  end

  def update
    @form = params.permit(:reason, :expires_on).to_h.symbolize_keys
    renews = CisExceptions.renews?(@exception, @form[:expires_on])
    return refuse(:edit) unless second_factor(new_one: renews)

    finish(CisExceptions.save!(@exception, actor: current_operator, params: @form, stepped_up: stepped_up?), :edit) do |exception|
      "Exception #{renews ? 'renewed' : 'changed'} for #{exception.target_words}, until #{helpers.long_date(exception.expires_on)}."
    end
  end

  def end_exception
    @form = { reason: @exception.reason, expires_on: @exception.expires_on.iso8601 }
    finish(CisExceptions.end!(@exception, actor: current_operator), :edit) { |exception| "Exception ended for #{exception.target_words}." }
  end

  private

  def load_exception
    @exception = CisException.includes(:host, :created_by, :ended_by, cis_rule: :current_version).find(params[:id])
  end

  def form_params = params.permit(:rule, :to, :tag, :host, :host_id, :reason, :expires_on)

  # Whether to go on: no code is needed as far as this request can see, or it passed. If not, the problem is in @errors.
  # CisExceptions counts again under the operator's lock, for requests at the same time, so it is told stepped_up? and not this.
  def second_factor(new_one:)
    return true unless new_one && CisExceptions.step_up_needed?(current_operator)

    @second_factor_result = SecondFactors.step_up(operator_session: Current.operator_session, code: params[SecondFactorRequired::PARAM], purpose: "add_exceptions")
    return true if @second_factor_result.passed?

    @errors = { second_factor_code: "You have added more than #{CisExceptions::STEP_UP_ABOVE - 1} exceptions in #{CisExceptions::STEP_UP_WINDOW.in_minutes.to_i} minutes, so this one needs a code from your authenticator app." }
    nil
  end

  # Whether a code was accepted, now or in this session's open window. Not the same as needing none (review of #621).
  def stepped_up? = second_factor_result.passed?

  def finish(outcome, view)
    return redirect_to(cis_exceptions_path, notice: yield(outcome.exception)) if outcome.saved?

    @errors = outcome.errors
    refuse(view)
  end

  def refuse(view)
    view == :new ? load_form : @exception.reload
    status = if !@errors.key?(:second_factor_code) then :unprocessable_content
    elsif second_factor_result.status == :locked then :too_many_requests
    else :forbidden
    end
    render view, status:
  end

  def load_form
    @rules = CisRule.enabled.includes(:current_version).where.not(current_version_id: nil).sort_by { |rule| [ rule.current_version.title.downcase, rule.id ] }
    @tags = FleetList.tags_of(HostComplianceSummary.where.not(enrollment_state: "retired"))
    @ask_code = CisExceptions.step_up_needed?(current_operator)
  end
end
