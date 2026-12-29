# What an operator does on the Load test tab, for ops/test/load-test-run.sh: the app's own pages and forms, with their CSRF
# tokens, in a second process. Only the sign-in is left out. LOAD_TEST_DO is "start HOSTS DATA MINUTES [ARRIVAL]", "stop", "page", "page-of-last", or
# "cookie" for a signed-in browser's cookie.
operator = Operator.find_by!(email: "operator@example.com")
if ENV["LOAD_TEST_DO"] == "cookie"
  OperatorAllowlistEntry.find_or_create_by!(email: operator.email)
  request = ActionDispatch::Request.new(Rails.application.env_config.merge("HTTPS" => "on", "HTTP_HOST" => ENV.fetch("FLEET_DASHBOARD_HOST")))
  key = Rails.application.config.session_options[:key]
  request.cookie_jar.encrypted[key] = { value: { "session_id" => SecureRandom.hex(16), "operator_session_token" => OperatorSession.start!(operator).last } }
  print "#{key}=#{CGI.escape(request.cookie_jar[key])}"
  exit
end
ApplicationController.define_method(:require_operator!) { Current.operator = operator }
browser = ActionDispatch::Integration::Session.new(Rails.application)
browser.host!(ENV.fetch("FLEET_DASHBOARD_HOST"))
browser.https!
page = -> { Nokogiri::HTML(browser.response.body) }
open = lambda do |path|
  browser.get(path)
  browser.follow_redirect! while browser.response.redirect?
end
open.call(ENV["LOAD_TEST_DO"] == "page-of-last" ? "/load-test/runs/#{LoadTestRun.maximum(:id)}" : "/load-test")
what, *settings = ENV.fetch("LOAD_TEST_DO").split
unless what.start_with?("page")
  form = page.call.at_css(what == "start" ? "form.lt-form" : "form[action$='/stop']") or abort "there is no form to #{what}: #{page.call.at_css('main').text.squish}"
  fields = { authenticity_token: form.at_css("input[name=authenticity_token]")["value"] }
  hosts, data, minutes, arrival = settings
  fields.merge!(hosts: "other", other_hosts: hosts, data:, minutes:, arrival:) if what == "start"
  browser.post(form["action"], params: fields)
  browser.follow_redirect! while browser.response.redirect?
end
print page.call.at_css("main").text.squish.sub(/\A.*?(?=Load test)/, "")
