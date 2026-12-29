# The theme the operator chooses in the account menu (UX-DARK #540, FR-6.1). A preference of their own that changes nothing
# others see, so it is not in the audit log.
class ThemesController < ApplicationController
  def update
    theme = params[:theme]
    return head :unprocessable_content unless Operator::THEMES.include?(theme) # the menu sends no other

    current_operator.update!(theme:)
    respond_to do |format|
      # The page stays as it is, with what is typed in it and a secret shown once; the theme controller applies the choice.
      format.turbo_stream { render turbo_stream: turbo_stream.replace("theme", partial: "layouts/theme", locals: { chosen: true }) }
      format.html { redirect_back_or_to root_path }
    end
  end
end
