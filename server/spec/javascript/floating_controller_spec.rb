require "rails_helper"
require "open3"

# The floating Stimulus controller (the overview's "How this is ranked", #541): Escape closes it and gives the focus back to its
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
    console.log(JSON.stringify([run(true, (c) => c.close()), run(false, (c) => c.close()), run(true, (c) => c.leave({ target: "inside" })), run(true, (c) => c.leave({ target: "outside" }))]))
  JS

  before { skip "node is not installed" unless system("node", "--version", out: File::NULL, err: File::NULL) }

  it "closes with Escape and with a press outside, and not with one inside" do
    out, err, status = Open3.capture3("node", "--input-type=module", "-e", harness, Rails.root.join("app/javascript/controllers/floating_controller.js").read)
    raise "node failed: #{err}" unless status.success?

    expect(JSON.parse(out)).to eq([ [ false, true ], [ false, false ], [ true, false ], [ false, false ] ])
  end
end
