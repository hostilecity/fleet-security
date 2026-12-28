require "rails_helper"
require "open3"

# The load-test-need Stimulus controller (FR-S.8): a changed setting asks for the line below the settings again. Run under
# Node with stand-ins for Stimulus and the form, loading the controller source as served.
RSpec.describe "load-test-need controller" do
  let(:harness) { <<~JS }
    const source = process.argv[1].replace(/^import \\{ Controller \\}.*$/m, "class Controller {}")
    const { default: LoadTestNeed } = await import("data:text/javascript," + encodeURIComponent(source))
    globalThis.FormData = class { *[Symbol.iterator]() { yield ["authenticity_token", "secret"]; yield ["hosts", "other"]; yield ["other_hosts", "50"]; yield ["data", "light"] } }
    const controller = new LoadTestNeed()
    controller.urlValue = "/load-test/need"
    controller.frameTarget = {}
    controller.otherTarget = { checked: false }
    controller.other()
    controller.check()
    console.log(JSON.stringify({ src: controller.frameTarget.src, other: controller.otherTarget.checked }))
  JS

  it "loads the frame with the settings, without the form's token, and typing a number chooses Other" do
    source = Rails.root.join("app/javascript/controllers/load_test_need_controller.js").read
    output, status = Open3.capture2e("node", "--input-type=module", "-e", harness, source)
    expect(status).to be_success, output
    expect(JSON.parse(output)).to eq("src" => "/load-test/need?hosts=other&other_hosts=50&data=light", "other" => true)
  end
end
