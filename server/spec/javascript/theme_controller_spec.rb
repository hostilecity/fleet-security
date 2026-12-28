require "rails_helper"
require "open3"

# The theme Stimulus controller (UX-DARK #540): Turbo keeps <html>, so the theme that comes with a body is put there, unless the
# body is an old copy (review of #641, S1).
RSpec.describe "theme controller" do
  let(:harness) { <<~JS }
    const source = process.argv[1].replace(/^import \\{ Controller \\}.*$/m, "class Controller {}")
    const meta = { setAttribute(name, value) { this[name] = value } }
    const root = { dataset: { theme: "system" } }
    const kept = {}, shown = []
    globalThis.document = { documentElement: root, querySelector: (selector) => selector === 'meta[name="color-scheme"]' ? meta : null }
    globalThis.sessionStorage = { getItem: (key) => kept[key] ?? null, setItem: (key, value) => { kept[key] = value } }
    globalThis.window = { addEventListener: (_, call) => shown.push(call), removeEventListener: (_, call) => shown.splice(shown.indexOf(call), 1) }
    const { default: Theme } = await import("data:text/javascript," + encodeURIComponent(source))
    const page = (choiceValue, versionValue) => {
      const buttons = ["system", "light", "dark"].map((value) => ({ value, setAttribute(name, state) { this[name] = state } }))
      const theme = Object.assign(new Theme(), { choiceValue, versionValue, schemeValue: choiceValue === "system" ? "light dark" : choiceValue, element: { querySelectorAll: () => buttons } })
      return Object.assign(theme, { buttons })
    }
    const state = (theme) => [root.dataset.theme, meta.content, theme.buttons.filter((button) => button["aria-pressed"] === "true").map((button) => button.value).join()]
    const show = (...args) => { const theme = page(...args); theme.choiceValueChanged(); return state(theme) }

    const result = {
      chosen: show("dark", 2), again: show("dark", 2), oldCopy: show("light", 1), newer: show("light", 3), oldCopyAfter: show("dark", 2),
      signedOut: show("system", 0), signedInAgain: show("dark", 4),
    }
    const back = page("light", 3)
    back.connect()
    root.dataset.theme = "light"
    shown.forEach((call) => call({ persisted: false }))
    result.loaded = root.dataset.theme
    shown.forEach((call) => call({ persisted: true }))
    result.broughtBack = state(back)
    back.disconnect()
    result.listeners = shown.length
    console.log(JSON.stringify(result))
  JS

  before { skip "node is not installed" unless system("node", "--version", out: File::NULL, err: File::NULL) }

  it "applies the theme of the newest page seen, and of a page for someone not signed in" do
    out, err, status = Open3.capture3("node", "--input-type=module", "-e", harness, Rails.root.join("app/javascript/controllers/theme_controller.js").read)
    raise "node failed: #{err}" unless status.success?

    dark = %w[dark dark dark]
    light = %w[light light light]
    expect(JSON.parse(out)).to eq(
      "chosen" => dark, "again" => dark, "oldCopy" => dark, "newer" => light, "oldCopyAfter" => light,
      "signedOut" => [ "system", "light dark", "system" ], "signedInAgain" => dark,
      "loaded" => "light", "broughtBack" => dark, "listeners" => 0
    )
  end
end
