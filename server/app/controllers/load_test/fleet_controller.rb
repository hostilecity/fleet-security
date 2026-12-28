module LoadTest
  # The simulated fleet (FR-S.8, ADR 0039, docs/backlog/specs/lt-sim-dash.md): passes a GET on to the running test's own copy
  # of the dashboard (SimulatedPage), and shows what it answers under this server's own headers. Nothing in the page may run
  # but one script of this server, and nothing in it may ask for, or send anything to, a path outside the simulated fleet.
  class FleetController < ApplicationController
    layout "simulated"

    def show
      run = LoadTestRun.newest_first.first if Rails.configuration.x.load_test.on
      return head(:not_found) unless SimulatedPage.path?(request.fullpath)
      return redirect_to(load_test_path) unless run && (run.finished? || run.state == "running")

      protect_page
      return render(:ended, status: :gone, locals: { run: }) if run.finished?

      answer = SimulatedPage.get(request.fullpath, host: request.host, headers: { "Accept" => request.headers["Accept"], "User-Agent" => request.user_agent })
      if answer.nil? then render :busy, status: :service_unavailable
      elsif answer.redirect then redirect_to answer.redirect
      elsif leaves?(answer.html) then render :busy, status: :service_unavailable
      else
        self.status = answer.status
        self.content_type = "text/html; charset=utf-8"
        self.response_body = answer.html
      end
    end

    private

    # A page that would lead the browser elsewhere by itself. No header can forbid that.
    def leaves?(html) = html.match?(/http-equiv/i)

    # Written out here, so nothing of the usual policy's 'self' is left: that is the real dashboard as well. A path that ends
    # in "/" allows what is under it.
    def protect_page
      request.content_security_policy = nil
      site = request.base_url
      fleet = "#{site}#{SimulatedPage::ROOT} #{site}#{SimulatedPage::ROOT}/"
      response.headers["content-security-policy"] = [
        "default-src 'none'", "script-src #{site}#{helpers.asset_path('load_test_refresh.js')}", "style-src #{site}/assets/", "font-src #{site}/assets/", "img-src #{site}/favicon.ico",
        "connect-src #{fleet}", "form-action #{fleet}", "base-uri 'none'", "frame-ancestors 'none'"
      ].join("; ")
      response.headers["x-frame-options"] = "DENY"
      response.headers["cache-control"] = "no-store"
    end

    # The page asking for itself again (load_test_refresh.js) keeps no session alive.
    def records_activity? = request.headers["X-Load-Test-Refresh"].blank?
  end
end
