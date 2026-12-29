import { Controller } from "@hotwired/stimulus"

// The fleet list's ticked rows (#343, UX-FLEET #542): "Select every host on this page", and the bar that says how many are ticked and
// what can be done with them. The page box's label is hidden in the HTML and shown only once this controller connects, so a browser
// without JavaScript never shows a box that does nothing; each row's own box and the bar's buttons work either way.
//
// A live refresh morphs the page to the server's copy (P1-D05), where nothing is ticked and the label is hidden. protect keeps each
// box as the operator left it while its row's figures change, so a ticked host that leaves the list is no longer counted. The label is
// shown again after every morph, since Stimulus does not connect a morphed element again, and the page box and the bar follow the rows
// the morph left (review of #345, S5).
//
// The bar never claims more than the server would do: how many of the ticked hosts cannot take the update now (each row says so), and
// no task at all above the most hosts one takes. The pages the buttons lead to check it all again.
export default class extends Controller {
  static targets = ["all", "item", "reveal", "count", "note", "update", "task"]
  static values = { limit: Number }

  connect() {
    this.onMorph = () => this.reveal()
    document.addEventListener("turbo:morph", this.onMorph)
    this.reveal()
  }

  disconnect() {
    document.removeEventListener("turbo:morph", this.onMorph)
  }

  reveal() {
    this.revealTargets.forEach((element) => { element.hidden = false })
    this.sync()
  }

  toggle() {
    this.itemTargets.forEach((item) => { item.checked = this.allTarget.checked })
    this.sync()
  }

  sync() {
    const ticked = this.itemTargets.filter((item) => item.checked)
    this.allTarget.checked = ticked.length > 0 && ticked.length === this.itemTargets.length
    this.allTarget.indeterminate = ticked.length > 0 && ticked.length < this.itemTargets.length
    if (this.hasCountTarget) this.tell(ticked)
  }

  tell(ticked) {
    this.write(this.countTarget, ticked.length ? `${ticked.length} selected` : "")
    if (!this.hasUpdateTarget) return

    const over = ticked.length > this.limitValue
    const unable = ticked.filter((item) => item.dataset.updates !== "true").length
    const none = unable === ticked.length
    this.updateTarget.disabled = over || none
    this.taskTarget.disabled = over
    if (!ticked.length) this.write(this.noteTarget, "")
    else if (over) this.write(this.noteTarget, `A task takes at most ${this.limitValue} hosts.`)
    else if (none) this.write(this.noteTarget, ticked.length === 1 ? "It cannot take updates now." : "None can take updates now.")
    else this.write(this.noteTarget, unable ? `${unable} cannot take updates now.` : "")
  }

  // Only a change is written, so a screen reader is told only of one.
  write(target, words) {
    if (target.textContent !== words) target.textContent = words
  }

  protect(event) {
    if (event.detail.attributeName === "checked" && this.itemTargets.includes(event.target)) event.preventDefault()
  }
}
