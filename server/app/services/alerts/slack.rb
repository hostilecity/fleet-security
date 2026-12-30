module Alerts
  # A message for a Slack incoming webhook (FR-6.5, ADR 0050): Block Kit, and the plain text that notifications show.
  #
  # Every name is in a plain_text object, where Slack reads no markup, so *, _, `, <!channel>, <@U1> and <https://…|text> stay
  # text. &, < and > are escaped besides, as Slack asks for all text, which is what protects the notification's text. The only
  # link is the server's own.
  module Slack
    HEADER_MAX = 150 # characters Slack takes in a header, and in a section below
    SECTION_MAX = 3_000
    ESCAPES = { "&" => "&amp;", "<" => "&lt;", ">" => "&gt;" }.freeze

    LISTS = [ Words::LISTED, 5, 2, 0 ].freeze

    module_function

    # With shorter lists when a section would be too long, so that what is cut is counted.
    def body(message)
      digest = header(Words.title(message)) if message["alerts"]
      sections = LISTS.lazy.map { |listed| Words.sections(message, listed:) }.find { |parts| parts.all? { |part| fits?(part.lines.join("\n"), SECTION_MAX) } } || Words.sections(message, listed: LISTS.last)
      blocks = sections.flat_map { |part| [ header(part.title), (section(plain(part.lines.join("\n"), SECTION_MAX)) if part.lines.any?), section(link(part.url)) ].compact }
      ActiveSupport::JSON.encode(text: escape(Words.title(message), SECTION_MAX), mrkdwn: false, link_names: false, unfurl_links: false, unfurl_media: false,
                                 blocks: [ digest, *blocks, { type: "context", elements: [ plain(Words.reason(message), SECTION_MAX) ] } ].compact)
    end

    def header(text) = { type: "header", text: plain(text, HEADER_MAX) }

    def section(text) = { type: "section", text: }

    def plain(text, max) = { type: "plain_text", text: escape(text, max), emoji: false }

    # verbatim: Slack looks for no names or addresses of its own in it.
    def link(url) = { type: "mrkdwn", text: "<#{escape(url, SECTION_MAX).gsub('|', '%7C')}|#{Words::LINK}>", verbatim: true }

    def fits?(text, max) = text.each_char.sum { |char| ESCAPES.fetch(char, char).length } <= max

    # Escaped, and cut so that what is sent fits, never inside an escape.
    def escape(text, max)
      escaped = text.each_char.map { |char| ESCAPES.fetch(char, char) }
      return escaped.join if escaped.sum(&:length) <= max

      room = max - 1
      "#{escaped.take_while { |char| (room -= char.length) >= 0 }.join}…"
    end

    private_class_method :header, :section, :plain, :link, :fits?, :escape
  end
end
