import { Controller } from "@hotwired/stimulus"

// Keeps a disclosure the operator opened open through live page refreshes (the Vulnerabilities tab's package groups):
// a refresh morphs the page to the server's copy, which renders the groups collapsed and would close them. Only the
// removal of "open" is stopped, so a refresh can still open a group (a text search opens what it finds). Turbo 8's
// morph (Idiomorph) names a removal "remove" in turbo:before-morph-attribute (review of #253, B1); the spec drives
// Turbo's own morph code, so a change of that name fails it.
//
// A disclosure that holds what the address names (#work, #score) opens when the page is drawn: a browser does that when it loads a page, and
// Turbo's visits do not (UX-HOST #543).
export default class extends Controller {
  closed = new WeakMap()

  connect() {
    // toggle does not bubble; the capture sees the disclosures inside the element too.
    this.element.addEventListener("toggle", (event) => this.toggled(event), { capture: true })
    const target = document.getElementById(window.location.hash.slice(1))
    if (!(this.element instanceof HTMLDetailsElement) || !target || !this.element.contains(target)) return
    this.element.open = true
    target.scrollIntoView()
  }

  // One that was closed stays closed through a refresh of the same address too, though the server draws it open. At another address, which a
  // search or a filter leads to in the same page, the server says again what is open.
  toggled({ target }) {
    if (target.open) this.closed.delete(target)
    else this.closed.set(target, this.address)
  }

  get address() {
    return window.location.pathname + window.location.search
  }

  protect(event) {
    const { attributeName, mutationType } = event.detail
    if (!(event.target instanceof HTMLDetailsElement) || attributeName !== "open") return
    if (mutationType === "remove" || this.closed.get(event.target) === this.address) event.preventDefault()
  }
}
