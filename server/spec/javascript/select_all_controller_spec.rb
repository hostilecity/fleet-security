require "rails_helper"
require "open3"

# The select-all Stimulus controller (#343, #542): the "every host on this page" box, the ticks through a live refresh, and what the
# selection bar says.
RSpec.describe "select-all controller" do
  let(:harness) { <<~JS }
    const source = process.argv[1].replace(/^import \\{ Controller \\}.*$/m, "class Controller {}")
    const { default: SelectAll } = await import("data:text/javascript," + encodeURIComponent(source))
    const listeners = {}
    globalThis.document = {
      addEventListener: (name, fn) => { (listeners[name] ||= new Set()).add(fn) },
      removeEventListener: (name, fn) => { listeners[name]?.delete(fn) },
      dispatch: (name) => { (listeners[name] || []).forEach((fn) => fn()) }
    }
    const label = { hidden: true }
    const all = { checked: false, indeterminate: false }
    const items = [{ checked: true }, { checked: false }, { checked: false }]
    const c = new SelectAll()
    c.allTarget = all
    c.itemTargets = items
    c.revealTargets = [label]
    const snap = () => ({ hidden: label.hidden, checked: all.checked, indeterminate: all.indeterminate, items: items.map((i) => i.checked) })
    const steps = []
    c.connect(); steps.push(snap())
    all.checked = true; c.toggle(); steps.push(snap())
    items[0].checked = false; c.sync(); steps.push(snap())
    all.checked = false; c.toggle(); steps.push(snap())
    // A live refresh's morph puts the server's hidden label and unticked rows back (review of #345, S5).
    label.hidden = true; items[1].checked = true; document.dispatch("turbo:morph"); steps.push(snap())
    // Once disconnected, it no longer listens.
    c.disconnect(); label.hidden = true; document.dispatch("turbo:morph"); steps.push(snap())
    console.log(JSON.stringify(steps))
  JS

  before { skip "node is not installed" unless system("node", "--version", out: File::NULL, err: File::NULL) }

  it "shows the page box, then ticks, clears, and reports a mixed selection, and shows it again after a live refresh" do
    out, err, status = Open3.capture3("node", "--input-type=module", "-e", harness, Rails.root.join("app/javascript/controllers/select_all_controller.js").read)
    raise "node failed: #{err}" unless status.success?

    expect(JSON.parse(out)).to eq([
      { "hidden" => false, "checked" => false, "indeterminate" => true, "items" => [ true, false, false ] },
      { "hidden" => false, "checked" => true, "indeterminate" => false, "items" => [ true, true, true ] },
      { "hidden" => false, "checked" => false, "indeterminate" => true, "items" => [ false, true, true ] },
      { "hidden" => false, "checked" => false, "indeterminate" => false, "items" => [ false, false, false ] },
      { "hidden" => false, "checked" => false, "indeterminate" => true, "items" => [ false, true, false ] },
      { "hidden" => true, "checked" => false, "indeterminate" => true, "items" => [ false, true, false ] }
    ])
  end

  let(:bar) { <<~JS }
    const source = process.argv[1].replace(/^import \\{ Controller \\}.*$/m, "class Controller {}")
    const { default: SelectAll } = await import("data:text/javascript," + encodeURIComponent(source))
    const said = (updates, limit) => {
      const c = new SelectAll()
      Object.assign(c, { limitValue: limit, hasCountTarget: true, hasUpdateTarget: true, countTarget: { textContent: "Selected hosts" }, noteTarget: { textContent: "" }, updateTarget: {}, taskTarget: {}, allTarget: {},
                         itemTargets: updates.map((able) => ({ checked: true, dataset: { updates: String(able) } })) })
      c.sync()
      return [c.countTarget.textContent, c.noteTarget.textContent, !c.updateTarget.disabled, !c.taskTarget.disabled]
    }
    const c = new SelectAll(), box = {}
    c.itemTargets = [box]
    const stopped = (target, attributeName) => { let prevented = false; c.protect({ target, detail: { attributeName }, preventDefault: () => { prevented = true } }); return prevented }
    console.log(JSON.stringify([said([true, true], 25), said([true, false, false], 25), said([false], 25), said([false, false], 25), said([true, true, true], 2),
                                [stopped(box, "checked"), stopped(box, "class"), stopped({}, "checked")]]))
  JS

  it "says how many of the ticked hosts cannot take updates, offers no task above the limit, and keeps the ticks through a morph" do
    out, err, status = Open3.capture3("node", "--input-type=module", "-e", bar, Rails.root.join("app/javascript/controllers/select_all_controller.js").read)
    raise "node failed: #{err}" unless status.success?

    expect(JSON.parse(out)).to eq([
      [ "2 selected", "", true, true ], [ "3 selected", "2 cannot take updates now.", true, true ], [ "1 selected", "It cannot take updates now.", false, true ],
      [ "2 selected", "None can take updates now.", false, true ], [ "3 selected", "A task takes at most 2 hosts.", false, false ], [ true, false, false ]
    ])
  end
end
