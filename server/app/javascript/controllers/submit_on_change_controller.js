import { Controller } from "@hotwired/stimulus"

// Sends a form of choices when one changes (the fleet list's row height and columns), so it needs no button. Choices made close
// together are sent as one. Until the answer is in, a live refresh does not put back what was just chosen: the server's copy may be
// from before it.
export default class extends Controller {
  static values = { wait: { type: Number, default: 250 } }

  changed() {
    clearTimeout(this.timer)
    this.pending = true
    this.timer = setTimeout(() => {
      this.timer = null
      this.element.requestSubmit()
    }, this.waitValue)
  }

  // turbo:submit-end. A choice made meanwhile has a timer of its own.
  sent() {
    if (!this.timer) this.pending = false
  }

  protect(event) {
    if (this.pending && event.detail.attributeName === "checked") event.preventDefault()
  }

  disconnect() {
    clearTimeout(this.timer)
  }
}
