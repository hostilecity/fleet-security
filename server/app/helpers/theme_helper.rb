# The theme of every page (UX-DARK #540): the operator's choice, and the system's for someone not signed in. The server writes it
# on <html>, so the first paint is right without a script.
module ThemeHelper
  # What the browser may paint before the stylesheet is there, and its own controls and scroll bars.
  COLOR_SCHEMES = { "system" => "light dark", "light" => "light", "dark" => "dark" }.freeze

  def theme = current_operator&.theme || "system"

  # For the theme controller, which applies it where Turbo replaces only the body. The version tells an old copy of a page from a
  # new one: every choice, and every sign-in, moves the operator's updated_at.
  def theme_data = { theme_choice_value: theme, theme_scheme_value: COLOR_SCHEMES.fetch(theme), theme_version_value: current_operator && (current_operator.updated_at.to_r * 1000).to_i }

  # A page that answers a form cannot be asked for again, and may show a secret once. Without a script a choice loads the page
  # again, so the control is left out there (the stylesheet knows).
  def theme_needs_script? = !request.get? && !request.head?
end
