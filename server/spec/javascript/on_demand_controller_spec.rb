require "rails_helper"
require "open3"

# The on-demand Stimulus controller (what the Vulnerabilities tab loads when a row or section is opened, #651): a live refresh
# keeps what was loaded while its address is the same, and loads a changed address over it; a failed load is marked, and tried
# again when the disclosure is opened again or the page is refreshed. Run under Node with stand-ins for Stimulus and the
# elements, loading the controller source as served. The events and attributes are Turbo's: the last example checks that the
# turbo.js this app ships still has them.
RSpec.describe "on-demand controller" do
  let(:harness) { <<~JS }
    const source = process.argv[1].replace(/^import \\{ Controller \\}.*$/m, "class Controller {}")
    const { default: OnDemand } = await import("data:text/javascript," + encodeURIComponent(source))
    const element = (attributes = {}) => {
      const map = new Map(Object.entries(attributes)), set = []
      return { set, getAttribute: (n) => map.get(n) ?? null, hasAttribute: (n) => map.has(n), removeAttribute: (n) => map.delete(n),
               setAttribute: (n, v) => { map.set(n, v); if (n === "src") set.push(v) }, all: () => Object.fromEntries(map) }
    }
    const start = (attributes = {}) => {
      const controller = new OnDemand()
      const details = Object.assign(new EventTarget(), { open: true })
      controller.frameTarget = element({ src: "/a?v=1", ...attributes })
      controller.element = { closest: () => details }
      controller.connect()
      return { controller, details, frame: controller.frameTarget }
    }
    // A refresh: whether the morph was stopped, what the frame was told to load, and its attributes after.
    const refresh = ({ controller, frame }, src, { current = frame, removed = false } = {}) => {
      let stopped = false
      controller.keep({ detail: { currentElement: current, newElement: removed ? undefined : element(src ? { src } : {}) }, preventDefault: () => { stopped = true } })
      return { stopped, loaded: frame.set.splice(0), attributes: frame.all() }
    }
    const fail = ({ controller, frame }, type, target = frame) => {
      let stopped = false
      controller.failed({ type, target, preventDefault: () => { stopped = true } })
      return { stopped, attributes: frame.all() }
    }
    const reopen = ({ details, frame }, open = true) => { details.open = open; details.dispatchEvent(new Event("toggle")); return { loaded: frame.set.splice(0), attributes: frame.all() } }

    const loaded = start({ complete: "" }), busy = start({ busy: "" }), closed = start(), missing = start({ complete: "" }), offline = start(), gone = start()
    const out = {
      same: refresh(loaded, "/a?v=1"), changed: refresh(loaded, "/a?v=2"), loading: refresh(busy, "/a?v=1"), not_opened: refresh(closed, "/a?v=2"),
      row_removed: refresh(loaded, null, { removed: true }), other_element: refresh(loaded, "/a?v=3", { current: element() }), now_with_the_page: refresh(loaded, null),
      missing: fail(missing, "turbo:frame-missing"), missing_refreshed: refresh(missing, "/a?v=1"),
      offline: fail(offline, "turbo:fetch-request-error"), closing: reopen(offline, false), reopened: reopen(offline), opened_again: reopen(offline),
      of_another: fail(start(), "turbo:frame-missing", element())
    }
    fail(gone, "turbo:frame-missing"); gone.controller.disconnect(); out.disconnected = reopen(gone).loaded
    console.log(JSON.stringify(out))
  JS

  def run
    out, err, status = Open3.capture3("node", "--input-type=module", "-e", harness, Rails.root.join("app/javascript/controllers/on_demand_controller.js").read)
    raise "node failed: #{err}" unless status.success?

    JSON.parse(out)
  end

  it "keeps what was loaded through a refresh, loads a changed address, and retries a load that failed" do
    skip "node is not installed" unless system("node", "--version", out: File::NULL, err: File::NULL)

    expect(run).to match(
      "same" => { "stopped" => true, "loaded" => [], "attributes" => { "src" => "/a?v=1", "complete" => "" } },
      "changed" => { "stopped" => true, "loaded" => [ "/a?v=2" ], "attributes" => { "src" => "/a?v=2" } },
      "loading" => { "stopped" => true, "loaded" => [], "attributes" => { "src" => "/a?v=1", "busy" => "" } },
      "not_opened" => include("stopped" => false, "loaded" => []), # the morph gives it the new address
      "row_removed" => include("stopped" => false, "loaded" => []), "other_element" => include("stopped" => false, "loaded" => []),
      "now_with_the_page" => include("stopped" => false, "loaded" => []), # a page that draws the row itself
      "missing" => { "stopped" => true, "attributes" => { "src" => "/a?v=1", "complete" => "", "data-failed" => "" } },
      "missing_refreshed" => { "stopped" => true, "loaded" => [ "/a?v=1" ], "attributes" => { "src" => "/a?v=1" } },
      "offline" => { "stopped" => false, "attributes" => { "src" => "/a?v=1", "data-failed" => "" } },
      "closing" => include("loaded" => []), "reopened" => { "loaded" => [ "/a?v=1" ], "attributes" => { "src" => "/a?v=1" } }, "opened_again" => include("loaded" => []),
      "of_another" => { "stopped" => false, "attributes" => { "src" => "/a?v=1" } }, "disconnected" => []
    )
  end

  it "relies on events and attributes that the turbo.js this app ships has" do
    turbo = Pathname(Gem.loaded_specs.fetch("turbo-rails").full_gem_path).join("app/assets/javascripts/turbo.js").read
    expect(turbo).to include('dispatch("turbo:before-morph-element", {', 'dispatch("turbo:frame-missing", {', 'dispatch("turbo:fetch-request-error", {', 'setAttribute("complete", "")', 'setAttribute("busy"')
  end
end
