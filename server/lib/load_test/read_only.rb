require_relative "../middleware/host_separation"

module LoadTest
  # The dashboard of a test's copy (FR-S.8, ADR 0039, docs/backlog/specs/lt-sim-dash.md), under SimulatedPage::ROOT on the
  # copy's own Unix socket. config.ru puts it in front of the app in the load test's container, and nowhere else.
  #
  # It answers GET for the pages in PAGES, for a fixed viewer, and gives only their main part. From that it takes out every
  # form that is not a GET one, every link to another page, and all scripts: here, for all pages at once, so the pages
  # themselves know nothing of it, and a new form or link needs no thought. This makes the pages read well. That they can do
  # nothing is not left to the copy: the real server sees to it (Markup).
  class ReadOnly
    PAGES = %w[
      overview#show cves#index cves#show compliance#hosts
      hosts#index hosts#show host_configs#show host_configs#compare host_packages#show host_packages#compare host_vulnerabilities#show host_vulnerabilities#package host_tasks#show
      tasks#index tasks#show task_batches#show compliance#index risk#show risk#decisions rules#index rules#show rule_versions#show data_sources#show data_sources#import
      agent_releases#index audit_entries#index
    ].freeze
    # What asks an operator to set this server up, or is empty without its form or links. Here it would be taken for the real
    # server's.
    SETTING_UP = %w[advisory_freshness advisory_freshness_off triage_freshness signal_freshness no_second_factor no_release_key upload up report_requests save_view export host_actions].freeze
    VIEWER = "load_test.viewer".freeze # a key of the Rack environment, which no header can set

    # For the dashboard's controllers: the operator whom the fill made, instead of a sign-in, and the copy's layout. It
    # changes requests with VIEWER only.
    module Viewer
      private

      def page_layout = request.env[VIEWER] ? "load_test_copy" : super

      def require_operator!
        return super unless request.env[VIEWER]

        Current.operator = Operator.order(:id).first!.tap { |viewer| viewer.set_up_dismissed_at = Time.current } # never saved; the steps would be the real server's
        Current.operator_session = OperatorSession.new(operator: Current.operator) # never saved; some pages ask it for a second factor
      end
    end

    def self.install = ApplicationController.prepend(Viewer)

    # Whether the copy shows the page at this path, which is below ROOT.
    def self.page?(path)
      route = Rails.application.routes.recognize_path("https://#{HostSeparation.dashboard_host}#{path.presence || '/'}", method: :get)
      PAGES.include?("#{route[:controller]}##{route[:action]}")
    rescue ActionController::RoutingError
      false
    end

    def initialize(app)
      @app = app
    end

    def call(env)
      return HostSeparation::NOT_FOUND.dup unless HostSeparation.load_test_socket?(env) && env["REQUEST_METHOD"] == "GET"
      return [ FleetController::NOT_SHOWN.keys.first, {}, [] ] unless self.class.page?(env["PATH_INFO"])

      # The app's own middleware refuses pages on a Unix socket, which is the check-in's in the real server.
      status, headers, body = @app.call(env.except("puma.socket", "HTTP_COOKIE").merge(VIEWER => true, "HTTP_HOST" => HostSeparation.dashboard_host))
      return [ status, headers, body ] unless status == 200 && headers["content-type"].to_s.start_with?("text/html")

      html = +""
      body.each { |part| html << part }
      body.close if body.respond_to?(:close)
      html = tidy(html)
      [ status, headers.merge("content-length" => html.bytesize.to_s), [ html ] ]
    end

    private

    def tidy(html)
      page = Nokogiri::HTML5::Document.parse(html, max_tree_depth: -1)
      main = page.at_css("main")
      SETTING_UP.each { |id| main.css("##{id}").each { |part| (part.name == "h2" ? part.parent : part).remove } }
      main.css("form").each { |form| remove_form(form) unless form["method"].to_s.downcase.in?([ "", "get" ]) && shown?(form["action"].to_s) }
      main.css("script, turbo-cable-stream-source").each(&:remove)
      main.css("button").each { |button| button.remove if button.ancestors("form").empty? } # it would need a script
      main.css("a[href]").each { |link| remove_link(link) unless shown?(link["href"]) }
      page.to_html
    end

    # With its heading, the disclosure that holds nothing else, and the fields that belong to it from elsewhere on the page.
    def remove_form(form)
      return unwrap(form) if form.at_css("table")

      form.document.css("[form='#{form['id']}']").each(&:remove) if form["id"]
      form.previous_element&.then { |before| before.remove if before.name == "h2" }
      around = form.parent
      form.remove
      around.remove if around.name == "details" && around.element_children.map(&:name) == [ "summary" ]
    end

    # A form around a list, to do something with the rows ticked (the hosts): the list stays, without its boxes and buttons.
    def unwrap(form)
      form.css(".pick, .bulk, input, select, button").each(&:remove)
      form.css("[colspan]").each { |cell| cell["colspan"] = [ cell["colspan"].to_i - 1, 1 ].max.to_s }
      form.replace(form.children)
    end

    # A link in a sentence or a table leaves its words.
    def remove_link(link)
      link["class"].to_s.split.include?("btn") ? link.remove : link.replace(link.children)
    end

    def shown?(url)
      return true if url.start_with?("#", "?")

      path = url[/\A#{SimulatedPage::ROOT}(?=[\/?#]|\z)([^?#]*)/o, 1]
      path && self.class.page?(path)
    end
  end
end
