# The second factor for the changes of alerts that need it (ALERT-UI #548): every one of a destination, and pausing or deleting
# a rule. second_factor is what Alerts::Setup calls in the change's own transaction (confirm:). It locks the operator and then
# the factor, in the order that setting up, replacing and resetting a factor do (SecondFactorsController), and both stay locked
# until the change commits.
module ConfirmsAlertChanges
  private

  def second_factor(purpose, fresh: false)
    lambda do
      current_operator.lock!
      @second_factor_result = SecondFactors.step_up(operator_session: Current.operator_session, code: params[SecondFactorRequired::PARAM], purpose:, fresh:)
      @second_factor_result.passed?
    end
  end

  # The same page again, with what was typed, and nothing done.
  def refuse_code(view)
    response.headers["Cache-Control"] = "no-store"
    render view, status: (second_factor_result.status == :locked ? :too_many_requests : :forbidden)
  end
end
