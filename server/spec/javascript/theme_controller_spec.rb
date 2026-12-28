require "rails_helper"
require "open3"

# The theme Stimulus controller (UX-DARK #540): Turbo keeps <html>, so the theme that comes with a body is put there.
RSpec.describe "theme controller" do
  let(:harness) { <<~JS }
    const source = process.argv[1].replace(/^import \\{ Controller \\}.*$/m, "class Controller {}")
    let writes = 0
    const meta = { content: "light dark", setAttribute(name, value) { writes += 1; this[name] = value } }
    globalThis.document = { documentElement: { dataset: { theme: "system" } }, querySelector: (selector) => selector === 'meta[name="color-scheme"]' ? meta : null }
    const { default: Theme } = await import("data:text/javascript," + encodeURIComponent(source))
    const seen = [["system", "light dark"], ["dark", "dark"], ["dark", "dark"], ["light", "light"]].map(([choiceValue, schemeValue]) => {
      Object.assign(new Theme(), { choiceValue, schemeValue }).choiceValueChanged()
      return [document.documentElement.dataset.theme, meta.content, writes]
    })
    console.log(JSON.stringify(seen))
  JS

  before { skip "node is not installed" unless system("node", "--version", out: File::NULL, err: File::NULL) }

  it "applies a theme that is not the page's, and leaves one that is" do
    out, err, status = Open3.capture3("node", "--input-type=module", "-e", harness, Rails.root.join("app/javascript/controllers/theme_controller.js").read)
    raise "node failed: #{err}" unless status.success?

    expect(JSON.parse(out)).to eq([ [ "system", "light dark", 0 ], [ "dark", "dark", 1 ], [ "dark", "dark", 1 ], [ "light", "light", 2 ] ])
  end
end
