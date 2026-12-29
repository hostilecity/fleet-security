# The theme of every page (UX-DARK #540): the operator's choice, and the system's for someone not signed in. The server writes it
# on <html>, so the first paint is right without a script.
module ThemeHelper
  # What the browser may paint before the stylesheet is there, and its own controls and scroll bars.
  COLOR_SCHEMES = { "system" => "light dark", "light" => "light", "dark" => "dark" }.freeze

  def theme = current_operator&.theme || "system"

  # For the theme controller, which applies it where Turbo replaces only the body. The version tells an old copy of a page from a
  # new one: every choice, and every sign-in, moves the operator's updated_at.
  def theme_data = { theme_choice_value: theme, theme_version_value: current_operator && (current_operator.updated_at.to_r * 1000).to_i }

  # Without a script a choice loads the page again, so the control is left out (by the stylesheet) where that would lose something:
  # on a page that answers a form, and on one kept out of Turbo's cache (turbo_exempts_page_from_cache), as every page is that
  # shows a secret once or asks for a code. The authenticator's key is one on a GET.
  def theme_needs_script? = !request.get? && !request.head? || content_for(:head).to_s.include?("turbo-cache-control")
end
