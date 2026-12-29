require "rails_helper"
require "open3"

# The floating Stimulus controller (the overview's "How this is ranked", #541; a page's Export menu, #556): Escape closes it and gives the focus back to its
# summary, and so does a press outside it, which keeps the focus where it went. Run under Node with a stand-in for Stimulus.
RSpec.describe "floating controller" do
  let(:harness) { <<~JS }
    const source = process.argv[1].replace(/^import \\{ Controller \\}.*$/m, "class Controller {}")
    const { default: Floating } = await import("data:text/javascript," + encodeURIComponent(source))
    const run = (open, act) => {
      let focused = false
      const controller = new Floating()
      controller.element = { open, contains: (target) => target === "inside", querySelector: () => ({ focus: () => { focused = true } }) }
      act(controller)
      return [controller.element.open, focused]
    }
    const place = (open, left) => {
      const names = new Set(["from-left"]), at = (left) => () => ({ left })
      const controller = new Floating()
      const box = { classList: { add: (name) => names.add(name), remove: (name) => names.delete(name) }, getBoundingClientRect: at(left) }
      controller.element = { open, querySelector: () => box, closest: () => ({ getBoundingClientRect: at(100) }) }
      controller.place()
      return [...names]
    }
    if (process.argv[2]) console.log(JSON.stringify([place(true, 300), place(true, 60), place(false, 60)]))
    else console.log(JSON.stringify([run(true, (c) => c.close()), run(false, (c) => c.close()), run(true, (c) => c.leave({ target: "inside" })), run(true, (c) => c.leave({ target: "outside" }))]))
  JS

  before { skip "node is not installed" unless system("node", "--version", out: File::NULL, err: File::NULL) }

  def run(*arguments)
    out, err, status = Open3.capture3("node", "--input-type=module", "-e", harness, Rails.root.join("app/javascript/controllers/floating_controller.js").read, *arguments)
    raise "node failed: #{err}" unless status.success?

    JSON.parse(out)
  end

  it "hangs from its button's left edge only where it would leave the content on the left" do
    expect(run("place")).to eq([ [], [ "from-left" ], [] ])
  end

  it "closes with Escape and with a press outside, and not with one inside" do
    expect(run).to eq([ [ false, true ], [ false, false ], [ true, false ], [ false, false ] ])
  end
end
