require "rails_helper"
require "open3"

# The submit-on-change Stimulus controller (the fleet list's row height and columns, #542): choices made close together are sent once,
# and a live refresh does not put a choice back before it is sent and answered.
RSpec.describe "submit-on-change controller" do
  let(:harness) { <<~JS }
    const source = process.argv[1].replace(/^import \\{ Controller \\}.*$/m, "class Controller {}")
    const { default: SubmitOnChange } = await import("data:text/javascript," + encodeURIComponent(source))
    let sent = 0
    const c = new SubmitOnChange()
    c.waitValue = 5
    c.element = { requestSubmit: () => { sent += 1 } }
    const wait = () => new Promise((resolve) => setTimeout(resolve, 20))
    const kept = (attributeName = "checked") => { let prevented = false; c.protect({ detail: { attributeName }, preventDefault: () => { prevented = true } }); return prevented }
    const steps = [kept()]
    c.changed(); c.changed(); steps.push(kept(), kept("class"), sent)
    await wait(); steps.push(sent, kept())
    c.changed(); c.sent(); steps.push(kept()) // the first answer, with another choice waiting
    await wait(); c.sent(); steps.push(sent, kept())
    c.changed(); c.disconnect(); await wait(); steps.push(sent)
    console.log(JSON.stringify(steps))
  JS

  before { skip "node is not installed" unless system("node", "--version", out: File::NULL, err: File::NULL) }

  it "sends once for choices made together, and protects them until the answer" do
    out, err, status = Open3.capture3("node", "--input-type=module", "-e", harness, Rails.root.join("app/javascript/controllers/submit_on_change_controller.js").read)
    raise "node failed: #{err}" unless status.success?

    expect(JSON.parse(out)).to eq([ false, true, false, 0, 1, true, true, 2, false, 2 ])
  end
end
