# What an operator does on the Load test tab, for ops/test/load-test-run.sh: the app's own pages and forms, with their CSRF
# tokens, in a second process. Only the sign-in is left out. LOAD_TEST_DO is "start HOSTS DATA MINUTES", "stop" or "page".
operator = Operator.find_by!(email: "operator@example.com")
ApplicationController.define_method(:require_operator!) { Current.operator = operator }
browser = ActionDispatch::Integration::Session.new(Rails.application)
browser.host!(ENV.fetch("FLEET_DASHBOARD_HOST"))
browser.https!
page = -> { Nokogiri::HTML(browser.response.body) }
open = lambda do |path|
  browser.get(path)
  browser.follow_redirect! while browser.response.redirect?
end
open.call("/load-test")
what, *settings = ENV.fetch("LOAD_TEST_DO").split
unless what == "page"
  form = page.call.at_css(what == "start" ? "form.lt-form" : "form[action$='/stop']") or abort "there is no form to #{what}: #{page.call.at_css('main').text.squish}"
  fields = { authenticity_token: form.at_css("input[name=authenticity_token]")["value"] }
  hosts, data, minutes = settings
  fields.merge!(hosts: "other", other_hosts: hosts, data:, minutes:) if what == "start"
  browser.post(form["action"], params: fields)
  browser.follow_redirect! while browser.response.redirect?
end
print page.call.at_css("main").text.squish.sub(/\A.*?(?=Load test)/, "")
