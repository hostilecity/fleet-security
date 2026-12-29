module LoadTest
  # The simulated fleet (FR-S.8, ADR 0039, docs/backlog/specs/lt-sim-dash.md): passes a GET on to the running test's own copy
  # of the dashboard (SimulatedPage) and shows what it answers in a page of this server's own: the document, the banner, the
  # menu and the one script are written here, and of the copy's page only what Markup lets through. The headers are a second
  # line: under them nothing could run or load, or ask for a path outside the simulated fleet.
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
      elsif answer.content
        @heading = answer.heading
        render :show, locals: { content: answer.content }
      else
        render NOT_SHOWN[answer.status] || (answer.status >= 500 ? :failed : :missing), status: answer.status
      end
    end

    # How the copy says that it does not show a page (ReadOnly).
    NOT_SHOWN = { 403 => :unavailable }.freeze

    private

    # Written out here, so nothing of the usual policy's 'self' is left: that is the real dashboard as well. A path that ends
    # in "/" allows what is under it. The stylesheet's own shapes of the status marks are data: addresses, which load nothing.
    def protect_page
      request.content_security_policy = nil
      site = request.base_url
      fleet = "#{site}#{SimulatedPage::ROOT} #{site}#{SimulatedPage::ROOT}/"
      response.headers["content-security-policy"] = [
        "default-src 'none'", "script-src #{site}#{helpers.asset_path('load_test_refresh.js')}", "style-src #{site}/assets/", "font-src #{site}/assets/", "img-src #{site}/favicon.ico data:",
        "connect-src #{fleet}", "form-action #{fleet}", "frame-src 'none'", "child-src 'none'", "object-src 'none'", "base-uri 'none'", "frame-ancestors 'none'"
      ].join("; ")
      response.headers["x-dns-prefetch-control"] = "off"
      response.headers["x-frame-options"] = "DENY"
      response.headers["cache-control"] = "no-store"
    end

    # A page asks for itself again every 10 seconds (load_test_refresh.js). That is not the operator's activity, so an open
    # page keeps no session alive. When the session has ended it is told so, and nothing else changes: the page stays, says
    # since when it is old, and the operator's next click leads to the sign-in.
    def refresh? = request.headers["X-Load-Test-Refresh"].present?

    def records_activity? = !refresh?

    def require_operator!
      return super unless refresh?

      Current.operator = operator_from_session
      head(:unauthorized) unless Current.operator
    end
  end
end
