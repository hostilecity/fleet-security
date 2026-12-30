module Alerts
  # A message for a Microsoft Teams webhook made with Workflows (FR-6.5, ADR 0050): one Adaptive Card.
  #
  # Every name is in a TextRun, which has no Markdown, so [text](https://…), **bold** and <at>name</at> stay text. Teams
  # mentions someone only where a card lists them (msteams.entities), and this one lists nobody. The only links are buttons to
  # the server's own pages.
  module Teams
    MAX_BYTES = 24.kilobytes # Teams takes 28 KB, and the workflow adds to it
    LISTS = [ Words::LISTED, 5, 2, 0 ].freeze

    module_function

    # With shorter lists when it would be too long.
    def body(message)
      LISTS.each do |listed|
        body = ActiveSupport::JSON.encode(type: "message", attachments: [ { contentType: "application/vnd.microsoft.card.adaptive", contentUrl: nil, content: card(message, listed) } ])
        return body if body.bytesize <= MAX_BYTES || listed == LISTS.last
      end
    end

    def card(message, listed)
      digest = [ line(Words.title(message), size: "Large", weight: "Bolder") ] if message["alerts"]
      parts = Words.sections(message, listed:).flat_map do |part|
        [ line(part.title, size: "Medium", weight: "Bolder", separator: digest.present?), *part.lines.map { |text| line(text) }, { type: "ActionSet", actions: [ { type: "Action.OpenUrl", title: Words::LINK, url: part.url } ] } ]
      end
      { "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", type: "AdaptiveCard", version: "1.4", body: [ *digest, *parts, line(Words.reason(message), size: "Small", isSubtle: true) ] }
    end

    # {{DATE(…)}} is a function of a card's own text and ${…} an expression of a card's template, wherever they stand. A space
    # after every { or $ that another { follows leaves neither, however many stand together.
    def line(text, separator: false, **look)
      { type: "RichTextBlock", inlines: [ { type: "TextRun", text: text.gsub(/[{$](?=\{)/) { |sign| "#{sign} " }, **look } ], **(separator ? { separator: true } : {}) }
    end

    private_class_method :card, :line
  end
end
