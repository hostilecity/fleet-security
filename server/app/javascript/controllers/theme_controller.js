import { Controller } from "@hotwired/stimulus"

// Puts the page's theme on <html> when it is not the one there (UX-DARK). The server writes it there itself, so a page that loads needs
// no script. Turbo keeps <html> and replaces only what is in it: this is for a choice made on the page, for signing out, and for a
// choice made in another tab, which arrives with the next page or live refresh.
export default class extends Controller {
  static values = { choice: String, scheme: String }

  choiceValueChanged() {
    const root = document.documentElement
    if (root.dataset.theme === this.choiceValue) return
    root.dataset.theme = this.choiceValue
    document.querySelector('meta[name="color-scheme"]')?.setAttribute("content", this.schemeValue)
  }
}
