# The theme of every page (UX-DARK #540): the operator's choice, and the system's for someone not signed in. The server writes it
# on <html>, so the first paint is right without a script.
module ThemeHelper
  # What the browser may paint before the stylesheet is there, and its own controls and scroll bars.
  COLOR_SCHEMES = { "system" => "light dark", "light" => "light", "dark" => "dark" }.freeze

  def theme = current_operator&.theme || "system"

  # For the theme controller, which applies it where Turbo replaces only the body.
  def theme_data = { theme_choice_value: theme, theme_scheme_value: COLOR_SCHEMES.fetch(theme) }
end
