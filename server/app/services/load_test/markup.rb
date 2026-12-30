module LoadTest
  # What the real server takes over from a page of a test's copy (FR-S.8, docs/backlog/specs/lt-sim-dash.md): the content of its
  # main part, and of that only what is listed here. The page is parsed, and what is listed is written anew, every text and
  # value escaped. So nothing passes that nobody thought of. Whatever else there is goes with all it holds.
  #
  # The copy may be hostile, so what is listed can load nothing, run nothing, and lead nowhere but to another page of the
  # simulated fleet. Rails' own sanitizer took 0.6 seconds for the longest page, and seconds for a hostile one.
  class Markup
    TOKENS = /\A[\w \-]{0,500}\z/
    TEXT = /\A.{0,1000}\z/m
    NUMBERS = /\A[\d \-.,%]{0,20000}\z/
    COMMON = { "id" => /\A[\w\-.:]{1,200}\z/, "class" => TOKENS, "title" => TEXT, "tabindex" => /\A(?:0|-1)\z/, "hidden" => /\A\z/, "role" => /\A(?:alert|group|status|region|img|search|list|note)\z/,
               "aria-label" => TEXT, "aria-labelledby" => TOKENS, "aria-describedby" => TOKENS, "aria-hidden" => TOKENS, "aria-current" => TOKENS, "aria-disabled" => TOKENS, "aria-sort" => TOKENS,
               "data-label" => TEXT }.freeze
    CELL = { "colspan" => /\A\d{1,3}\z/, "rowspan" => /\A\d{1,3}\z/, "scope" => TOKENS }.freeze
    # The filters of the shown pages. A field with another name goes: a password's or a code's, for example.
    FIELDS = %w[action actor actor_type applies arch baseline batch bucket by cis deadline debian dir distribution exposure facts findings fix from health hide_sign_ins host host_id other other_facts pro_fix q recovery restarts
                result rule severity signal silent sort state status tag target terminated to triage type vulns work].freeze
    NAME = /\A(?:#{Regexp.union(FIELDS).source})\z/
    ELEMENTS = {
      **%w[article aside b br button caption code dd del div dl dt fieldset figcaption figure h1 h2 h3 h4 i ins kbd label legend li ol p pre q section small span strong em summary table tbody tfoot thead tr ul nav].index_with({}),
      "a" => { "href" => :link }, "details" => { "open" => /\A\z/ }, "form" => { "action" => :link }, "meter" => %w[min max value].index_with(NUMBERS), "progress" => %w[max value].index_with(NUMBERS), "optgroup" => { "label" => TEXT },
      "option" => { "value" => TEXT, "selected" => // }, "select" => { "name" => NAME }, "td" => CELL, "th" => CELL, "time" => { "datetime" => TOKENS },
      "input" => { "type" => /\A(?:search|date|hidden)\z/, "name" => NAME, "value" => TEXT, "placeholder" => TEXT, "maxlength" => /\A\d{1,4}\z/ }
    }.freeze
    LINES = %w[x y x1 x2 y1 y2 cx cy r rx ry width height points].index_with(NUMBERS).freeze
    # A path is commands and numbers. An icon (NavigationHelper#icon) has paths and groups.
    PATH = { "d" => /\A[MmLlHhVvCcSsQqTtAaZz\d \-.,]{0,20000}\z/ }.freeze
    DRAWING = %w[rect line text circle ellipse polyline g title desc].index_with(LINES).merge("path" => PATH, "svg" => { "viewBox" => NUMBERS, "preserveAspectRatio" => /\Anone\z/ }).freeze
    EMPTY = %w[br input].freeze
    WRAPPER = "turbo-frame".freeze # around the progress of an evaluation: what is in it counts
    # More than any page of the app has: the longest, with 1,000 hosts, has 10,600 elements, 19 deep. While a page is
    # filtered, its web process does little else.
    MAX_ELEMENTS = 30_000
    MAX_DEPTH = 100
    MAX_ATTRIBUTES = 50
    TooMuch = Class.new(StandardError)

    # The content as safe HTML, and the first heading's text, or nil when the page has no main part.
    def self.of(html)
      raise TooMuch if html.count("<") > MAX_ELEMENTS * 2 # a start and an end each; told before the page is parsed

      page = Nokogiri::HTML5::Document.parse(html, max_tree_depth: MAX_DEPTH, max_attributes: MAX_ATTRIBUTES)
      raise TooMuch if page.xpath("count(//*)") > MAX_ELEMENTS

      main = page.at_css("main")
      main && new.of(main)
    rescue ArgumentError # deeper, or with more attributes
      raise TooMuch
    end

    def of(main)
      @out = +""
      main.children.each { |node| write(node) }
      [ @out.html_safe, main.at_css("h1")&.text.to_s.squish.truncate(200) ]
    end

    private

    def write(node)
      if node.text? then @out << ERB::Util.html_escape(node.text)
      elsif node.element? then node.namespace&.href == "http://www.w3.org/2000/svg" ? draw(node) : element(node)
      end
    end

    def element(node)
      return node.children.each { |child| write(child) } if node.name == WRAPPER

      allowed = ELEMENTS[node.name]
      return unless allowed && usable?(node)

      attributes = attributes(node, allowed)
      # A link to elsewhere leaves its words.
      return node.children.each { |child| write(child) } if node.name == "a" && !attributes.key?("href")

      attributes["method"] = "get" if node.name == "form"
      @out << "<" << node.name
      attributes.each { |name, value| @out << " " << name << '="' << ERB::Util.html_escape(value) << '"' }
      @out << ">"
      return if EMPTY.include?(node.name)

      node.children.each { |child| write(child) }
      @out << "</" << node.name << ">"
    end

    # A form is one to filter with: it stays in the simulated fleet, and has a field for it.
    def usable?(node)
      case node.name
      when "form"
        [ "", "get" ].include?(node["method"].to_s.downcase) && link(node["action"].to_s) &&
          node.css("select, input").any? { |field| field["name"].to_s.match?(NAME) && field["type"] != "hidden" && usable?(field) }
      when "input" then node["type"].to_s.match?(ELEMENTS["input"]["type"]) && node["name"].to_s.match?(NAME)
      when "select" then node["name"].to_s.match?(NAME)
      else true
      end
    end

    def attributes(node, allowed)
      node.attribute_nodes.each_with_object({}) do |attribute, kept|
        rule = allowed[attribute.name] || COMMON[attribute.name] or next
        value = attribute.value
        value = link(value) if rule == :link
        kept[attribute.name] = value if value && (rule == :link || value.match?(rule))
      end
    end

    # Within the page, or to a page of the simulated fleet.
    def link(url)
      url if url.match?(/\A[?#][\x21-\x7e]*\z/) || SimulatedPage.path?(url)
    end

    # A drawing holds shapes and words, and never HTML.
    def draw(node)
      allowed = DRAWING[node.name] or return
      @out << "<" << node.name
      attributes(node, allowed).each { |name, value| @out << " " << name << '="' << ERB::Util.html_escape(value) << '"' }
      @out << ">"
      node.children.each { |child| child.text? ? write(child) : (draw(child) if %w[svg g].include?(node.name) && child.element?) }
      @out << "</" << node.name << ">"
    end
  end
end
