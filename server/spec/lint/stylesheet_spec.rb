require "rails_helper"

# The stylesheet's colours are tokens (UX-SHELL, FR-6.1): written once by role, so a theme is a set of tokens and no rule is
# tied to one theme.
RSpec.describe "Stylesheet" do
  let(:css) { Rails.root.join("app/assets/stylesheets/application.css").read.gsub(%r{/\*.*?\*/}m, "") }
  let(:light) { css[/^:root \{.*?^\}/m] }
  let(:dark) { css[/:root\[data-theme="dark"\] \{.*?\}/m] }
  let(:rules) { css.sub(light, "").sub(dark, "") }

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
  it "drops a column of the fleet list only together with showing what qualifies the host under its name, and saying so beside its box" do
    display = lambda do |block, value|
      block.scan(/([^{}]+)\{ display: #{value}; \}/).flat_map { |selector,| selector.scan(/\.(?:c|for)-(cis|tags|version|reports|distribution)\b/).flatten.map { |column| [ selector[/:has\(#density_compact:checked\)/], selector[/\.moved|\.no-room/], column ] } }
    end
    blocks = css.scan(/^@container main \((max-width: [\d.]+rem)\) \{\n(.*?)^\}/m)
    dropped = blocks.flat_map do |width, block|
      display.(block, "none").map do |compact, _, column|
        expect(display.(block, "inline")).to include([ compact, ".no-room", column ]), "#{width} drops #{column} and does not say so"
        expect(display.(block, "block")).to include([ compact, ".moved", column ]), "#{width} drops #{column} and what it says" if FleetLayout::DROPPED.include?(column)
        [ compact.present?, column ]
      end
    end
    expect(dropped).to match_array([ true, false ].product(%w[distribution cis tags version reports]))
    expect(blocks.sum { |_, block| display.(block, "block").count { |_, kind,| kind == ".moved" } }).to eq(4) # and nowhere else
    expect(css).to include(".fleet .c-name > .moved { display: none; }")
  end

  it "prints in the light theme" do
    expect(css).to match(/@media not print \{\s*:root\[data-theme="dark"\]/)
  end
end
