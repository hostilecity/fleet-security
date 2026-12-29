import { Controller } from "@hotwired/stimulus"

// The settings of a load test (FR-S.8): when one changes, the line that says what the test needs is asked for again, with the
// Start button. Without this the line stays that of the settings shown first; the server checks again at the start.
export default class extends Controller {
  static targets = ["frame", "other"]
  static values = { url: String }

  check() {
    const settings = new URLSearchParams(new FormData(this.element))
    settings.delete("authenticity_token")
    this.frameTarget.src = `${this.urlValue}?${settings}`
  }

  // Typing a number chooses "Other".
  other() {
    this.otherTarget.checked = true
  }
}
