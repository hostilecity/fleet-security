import { Controller } from "@hotwired/stimulus"

// What a disclosure loads when it is opened (the Vulnerabilities tab's rows and closed sections, #651), in a lazy Turbo frame.
//
// - A live refresh (Turbo morph) would put the server's empty frame back over what was loaded. keep leaves a loaded or loading
//   frame as it is while its address is the same, and otherwise lets it load the new address over the old content: the
//   address holds a version that changes with what the content depends on.
// - A load that fails (no connection, an error, a sign-in page in place of the frame) is said beside the frame (data-failed,
//   the note's style), and tried again when the disclosure is opened again or the page is refreshed.
export default class extends Controller {
  static targets = ["frame"]

  connect() {
    this.src = this.frameTarget.getAttribute("src")
    this.details = this.element.closest("details")
    this.opened = () => { if (this.details.open && this.hasFailed) this.load(this.src) }
    this.details?.addEventListener("toggle", this.opened)
  }

  disconnect() {
    this.details?.removeEventListener("toggle", this.opened)
  }

  get hasFailed() {
    return this.frameTarget.hasAttribute("data-failed")
  }

  keep(event) {
    const { currentElement, newElement } = event.detail
    const src = newElement?.getAttribute?.("src")
    if (currentElement !== this.frameTarget || !src) return
    const frame = this.frameTarget
    if (!frame.hasAttribute("complete") && !frame.hasAttribute("busy") && !this.hasFailed) {
      this.src = src // not opened yet: the morph gives the frame its new address
      return
    }
    event.preventDefault()
    if (src !== this.src || this.hasFailed) this.load(src)
  }

  load(src) {
    this.src = src
    this.frameTarget.removeAttribute("data-failed")
    this.frameTarget.removeAttribute("complete")
    this.frameTarget.setAttribute("src", src)
  }

  failed(event) {
    if (event.target !== this.frameTarget) return
    if (event.type === "turbo:frame-missing") event.preventDefault() // Turbo would write "Content missing" over it
    this.frameTarget.setAttribute("data-failed", "")
  }
}
