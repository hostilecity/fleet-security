import { Controller } from "@hotwired/stimulus"

const NEWEST = "theme"

// Puts the page's theme on <html> when it is not the one there (UX-DARK). The server writes it there itself, so a page that loads needs
// no script. Turbo keeps <html> and replaces only what is in it: this is for a choice made on the page, for signing out, and for a
// choice made in another tab, which arrives with the next page or live refresh.
//
// A page can also be an old copy: Turbo shows one when going back and while a slow answer is on its way, and the browser keeps its own.
// Its version, the time the operator was last changed, tells it from the newest page this tab has seen, whose theme then stays.
export default class extends Controller {
  static values = { choice: String, scheme: String, version: Number }

  connect() {
    this.onShow = (event) => event.persisted && this.apply() // the browser brings a whole page back without connecting anything
    window.addEventListener("pageshow", this.onShow)
  }

  disconnect() {
    window.removeEventListener("pageshow", this.onShow)
  }

  choiceValueChanged() {
    this.apply()
  }

  apply() {
    const { choice, scheme } = this.newest()
    document.documentElement.dataset.theme = choice
    document.querySelector('meta[name="color-scheme"]')?.setAttribute("content", scheme)
    for (const button of this.element.querySelectorAll("button")) button.setAttribute("aria-pressed", String(button.value === choice))
  }

  // Pages for someone not signed in have no version: they follow the system, and are not remembered.
  newest() {
    const page = { choice: this.choiceValue, scheme: this.schemeValue, version: this.versionValue }
    if (!page.version) return page
    const seen = JSON.parse(sessionStorage.getItem(NEWEST))
    if (seen && seen.version > page.version) return seen
    sessionStorage.setItem(NEWEST, JSON.stringify(page))
    return page
  }
}
