import { Controller } from "@hotwired/stimulus"

// Closes a disclosure that floats over the page (the overview's "How this is ranked"): with Escape, which gives the focus back to its
// summary, and when a press lands outside it.
export default class extends Controller {
  close() {
    if (!this.element.open) return
    this.element.open = false
    this.element.querySelector("summary").focus()
  }

  leave({ target }) {
    if (!this.element.contains(target)) this.element.open = false
  }
}
