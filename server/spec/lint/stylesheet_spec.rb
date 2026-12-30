require "rails_helper"

# The stylesheet's colours are tokens (UX-SHELL, FR-6.1): written once by role, so a theme is a set of tokens and no rule is
# tied to one theme.
RSpec.describe "Stylesheet" do
  let(:css) { Rails.root.join("app/assets/stylesheets/application.css").read.gsub(%r{/\*.*?\*/}m, "") }
  let(:light) { css[/^:root \{.*?^\}/m] }
  let(:dark) { css[/:root\[data-theme="dark"\] \{.*?\}/m] }
  let(:follows_system) { css[/:root\[data-theme="system"\] \{.*?\}/m] }
  let(:rules) { [ light, dark, follows_system ].inject(css) { |rest, block| rest.sub(block, "") } }
  let(:themes) { { light: tokens(light), dark: tokens(light).merge(tokens(dark)) } }

  def tokens(block) = block.scan(/(--[\w-]+):\s*([^;]+);/).to_h

  it "writes colours only in the token blocks" do
    literal = /#\h{3,8}\b|\b(?:rgb|hsl|oklch)a?\(|:\s*(?:white|black|red|green)\b/i
    expect(rules.gsub(/url\([^)]*\)|url\("data:[^"]*"\)/, "").lines.grep(literal)).to eq([])
  end

  it "uses only tokens it defines, and defines none it does not use" do
    defined = css.scan(/(--[\w-]+)\s*:/).flatten.uniq
    used = css.scan(/var\((--[\w-]+)/).flatten.uniq
    expect(used - defined).to eq([])
    expect(defined - used).to eq([])
  end

  it "gives every surface, text, line, accent, status, and tint a dark value, and no token only dark" do
    roles = tokens(light).keys.grep(/\A--(surface|text(?!-(xs|sm|md|lg|xl|figure))|line|accent|on-accent|status|tint)/)
    expect(roles.size).to be > 15
    expect(roles - tokens(dark).keys).to eq([])
    expect(tokens(dark).keys - tokens(light).keys).to eq([])
  end

  # The Content Security Policy refuses them (NFR-1), so one in a view only looks as if it worked.
  it "is the only place with styles: no view or helper writes one inline" do
    sources = Rails.root.glob("app/{views,helpers}/**/*.{erb,rb}")
    expect(sources.select { |path| path.read.match?(/\sstyle=["']|\bstyle: ["']/) }.map { |path| path.relative_path_from(Rails.root).to_s }).to eq([])
  end

  # Review of #637, S6: a caveat goes under the host's name exactly where its column is dropped, so one of the two shows at any width.
  it "drops a column of the fleet list only together with showing what qualifies the host under its name, saying so in the Columns box, and saying the sort its heading showed" do
    display = lambda do |block, value|
      block.scan(/([^{}]+)\{ display: #{value}; \}/).flat_map { |selector,| selector.scan(/\.(?:c|for)-(cis|tags|version|reports|distribution)\b/).flatten.map { |column| [ selector[/:has\(#density_compact:checked\)/], selector[/\.moved|\.no-room|\.sorted/], column ] } }
    end
    blocks = css.scan(/^@container main \((max-width: [\d.]+rem)\) \{\n(.*?)^\}/m)
    dropped = blocks.flat_map do |width, block|
      display.(block, "none").map do |compact, _, column|
        expect(display.(block, "inline")).to include([ compact, ".no-room", column ]), "#{width} drops #{column} and does not say so"
        expect(display.(block, "block")).to include([ compact, ".moved", column ]), "#{width} drops #{column} and what it says" if FleetLayout::DROPPED.include?(column)
        expect(display.(block, "flex")).to include([ compact, ".sorted", column ]), "#{width} drops #{column} and does not say that the list is sorted by it" if FleetLayout::COLUMNS.fetch(column).last
        [ compact.present?, column ]
      end
    end
    expect(dropped).to match_array([ true, false ].product(%w[distribution cis tags version reports]))
    expect(blocks.sum { |_, block| display.(block, "block").count { |_, kind,| kind == ".moved" } }).to eq(4) # and nowhere else
    expect(css).to include(".fleet .c-name > .moved { display: none; }", ".sorted.in-heading { display: none; }")
  end

  # Review of #676: a name in a row that cannot shrink pushed a phone's page sideways, and at any width ran over the next lamp.
  it "ends a long host name on the overview's panel before the next lamp" do
    expect(css).to match(/^\.named \.lamps a \{ display: flex;[^}]* min-width: 0;/)
    expect(css).to include(".lamps li { display: grid; min-width: 0; }", ".named .tier-col { min-width: 0; }", ".named .lamps .name { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }")
  end

  it "gives a dark system the dark theme's own values" do
    expect(tokens(follows_system)).to eq(tokens(dark))
    expect([ dark, follows_system ]).to all(include("color-scheme: dark;"))
    expect(css).to match(/@media \(prefers-color-scheme: dark\) \{\s*:root\[data-theme="system"\]/)
  end

  it "prints in the light theme: both dark blocks are for other media than print, and nothing else is dark" do
    screens = css[/^@media not print \{.*?^\}/m]
    expect(screens).to include(dark, follows_system)
    expect(css.sub(screens, "")).not_to match(/data-theme|prefers-color-scheme|color-scheme: dark/)
  end

  # Review of #676: a filled lamp is a host that was heard from, so what stands for none is empty there too.
  it "leaves the empty sockets, a host not evaluated and the key's unlit mark empty in forced colours" do
    empty = css[/^ *([^{}\n]+)\{ background: Canvas !important; border: 1px solid CanvasText; \}/, 1].to_s
    expect(empty.split(/,(?![^(]*\))/).map(&:strip)).to include(".sockets .lamps i::before", ".tier-col.tn .lamps :is(a, i)::before", ".instrument-key .unlit")
  end

  it "prints no colour on its way to another" do
    expect(css[/^@media print \{.*?^\}/m]).to include("*, *::before, *::after { transition: none !important; }")
  end

  it "has the same colours on the static error pages, dark for a dark system, and light in print" do
    %w[400 404 406-unsupported-browser 422 500].each do |code|
      html = Rails.public_path.join("#{code}.html").read
      page_light = tokens(html[/^\s*:root \{.*?\}/m])
      page_dark = tokens(html[/@media screen and \(prefers-color-scheme: dark\) \{ :root \{ color-scheme: dark;.*?\}/])
      expect(page_light).to eq(themes[:light].slice(*page_light.keys)), code
      expect(page_light.merge(page_dark)).to eq(themes[:dark].slice(*page_light.keys)), code
      expect(html).to include('<meta name="color-scheme" content="light dark">'), code
    end
  end

  # WCAG 2.1 AA: 4.5 to 1 for text (1.4.3), 3 to 1 for the edges of controls and for shapes that mean something (1.4.11). The
  # lines between things (--line, --panel-line, --board-line) mean nothing by themselves, so they have no minimum. --line also fills
  # the Ignorable share of a bar, which is quiet on purpose: what is left of the bar, with its number in words beside it.
  describe "contrast" do
    def luminance(hex)
      red, green, blue = hex.delete("#").scan(/../).map { |part| (value = part.hex / 255.0) <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055)**2.4 }
      (0.2126 * red) + (0.7152 * green) + (0.0722 * blue)
    end

    def contrast(one, other)
      darker, lighter = [ luminance(one), luminance(other) ].sort
      (lighter + 0.05) / (darker + 0.05)
    end

    def too_low(theme, fronts, grounds, minimum)
      colours = themes.fetch(theme)
      fronts.product(grounds).filter_map { |front, ground| (ratio = contrast(colours.fetch(front), colours.fetch(ground))) < minimum and "#{front} on #{ground}: #{ratio.round(2)}" }
    end

    let(:names) { themes[:light].keys }
    let(:grounds) { names.grep(/\A--(surface|tint)/) }
    let(:lamps) { names.grep(/\A--lamp-(?!glow)/) }
    let(:texts) { %w[--text --text-muted --accent --accent-hover] + names.grep(/\A--status-/) }

    it "is computed as WCAG defines it" do
      expect(contrast("#000000", "#ffffff")).to eq(21)
      expect(contrast("#767676", "#ffffff").round(2)).to eq(4.54)
    end

    %i[light dark].each do |theme|
      it "is enough for every text and status colour on every ground, #{theme}" do
        expect(texts.size).to eq(10)
        expect(grounds.size).to eq(8)
        expect(too_low(theme, texts, grounds, 4.5)).to eq([])
        expect(too_low(theme, %w[--on-accent], %w[--accent --accent-hover], 4.5)).to eq([])
        expect(too_low(theme, %w[--panel-text --panel-muted --panel-ok --panel-warn], %w[--panel], 4.5)).to eq([])
        expect(too_low(theme, %w[--board-text --board-muted --board-warn --board-exploited], %w[--board], 4.5)).to eq([])
      end

      it "is enough for the edges of controls, the lamps, and the brand's mark, #{theme}" do
        expect(too_low(theme, %w[--line-strong], grounds, 3)).to eq([])
        expect(lamps.size).to eq(6)
        expect(too_low(theme, lamps, %w[--board], 3)).to eq([])
        expect(too_low(theme, %w[--door-lamp], %w[--panel], 3)).to eq([])
        expect(too_low(theme, %w[--brand-lamp], %w[--surface-rail --surface], 3)).to eq([])
      end
    end

    # Its lamps are checked against --board, so that has to be what is behind them; they have no rim to stand out by instead.
    it "has the overview's panel on the page itself in light, and every lamp in its own colour" do
      expect(themes[:light].fetch("--board")).to eq(themes[:light].fetch("--surface"))
      expect(rules).to match(/^\.instrument \{ background: var\(--board\);/)
      expect(rules).to match(/^\.lamps :is\(a, i\)::before \{[^}]*background: var\(--lamp\); \}/)
      { **(0..4).to_h { |tier| [ "t#{tier}", "--lamp-#{tier}" ] }, "tn" => "--lamp-off" }.each { |group, lamp| expect(rules).to include(".tier-col.#{group} { --lamp: var(#{lamp}); }") }
    end

    # The ratios above are of colours as written: what fades a part of the panel would lower them unseen.
    it "has nothing that fades the overview's panel or a lamp on it" do
      panel = /\.(?:instrument|tiers\b|tier-|lamps|named|t[0-4n]\b)|#panel\b/
      faded = rules.scan(/([^{};]+)\{([^{}]*)\}/).select { |selector, body| selector.match?(panel) && body.match?(/(?:\A|[\s;])(?:opacity|filter|backdrop-filter|mix-blend-mode|mask(?:-image)?):/) }
      expect(faded.map { |selector, _| selector.strip }).to eq([])
    end

    it "is enough for the simulated fleet's banner and bar, which are the same in both themes" do
      expect(themes[:dark].slice(*names.grep(/\A--sim/))).to eq(themes[:light].slice(*names.grep(/\A--sim/)))
      expect(%i[light dark].flat_map { |theme| too_low(theme, %w[--sim-text], %w[--sim], 4.5) + too_low(theme, %w[--panel-text], %w[--sim-bar], 4.5) + too_low(theme, %w[--sim-line], %w[--sim], 3) }).to eq([])
    end

    # A bar's part may be softened into the page: "fill: var(--x); opacity: 0.7" or a color-mix with the surface.
    it "is enough for the softened parts of bars" do
      softened = rules.scan(/fill: var\((--[\w-]+)\); opacity: ([\d.]+)/).map { |name, share| [ name, share.to_f ] } +
                 rules.scan(/fill: color-mix\(in srgb, var\((--[\w-]+)\) (\d+)%, var\(--surface\)\)/).map { |name, share| [ name, share.to_i / 100.0 ] }
      expect(softened.map(&:first)).to match_array(%w[--door-lamp --status-low --status-low --status-ok --status-warn])
      expect(rules.scan(/fill: color-mix/).size).to eq(1)
      ratios = themes.values.product(softened.reject { |name, _| name == "--door-lamp" }).map do |colours, (name, share)| # the lamp's glow is decoration
        parts = [ name, "--surface" ].map { |token| colours.fetch(token).delete("#").scan(/../).map(&:hex) }
        blend = parts.transpose.map { |part, ground| ((part * share) + (ground * (1 - share))).round }
        contrast(format("#%02x%02x%02x", *blend), colours.fetch("--surface"))
      end
      expect(ratios.size).to eq(8)
      expect(ratios).to all(be >= 3)
    end

    it "is checked for every colour, so a new one is given its minimum here" do
      colours = names.select { |name| themes[:light][name].match?(/\A#\h+\z/) }
      checked = texts + grounds + lamps + names.grep(/\A--(panel|board)(?!-line)/) + %w[--on-accent --line-strong --door-lamp --brand-lamp --sim --sim-text --sim-line --sim-bar]
      expect(colours - checked).to match_array(%w[--line --panel-line --board-line --qr-ground])
    end
  end
end
