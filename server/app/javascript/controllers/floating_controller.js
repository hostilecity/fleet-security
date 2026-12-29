import { Controller } from "@hotwired/stimulus"

// Closes a disclosure that floats over the page (the overview's "How this is ranked", a page's Export menu): with Escape, which
// gives the focus back to its summary, and when a press lands outside it. place, for a menu that can be anywhere in a row: it
// hangs from its button's right edge, or, where that would put it past the left edge of the page's content, from the left one.
export default class extends Controller {
  place() {
    const box = this.element.querySelector(".pop-menu")
    box.classList.remove("from-left")
    if (this.element.open && box.getBoundingClientRect().left < this.element.closest("main").getBoundingClientRect().left) box.classList.add("from-left")
  }

  close() {
    if (!this.element.open) return
    this.element.open = false
    this.element.querySelector("summary").focus()
  }

  leave({ target }) {
    if (!this.element.contains(target)) this.element.open = false
  }
}
