import { Controller } from "@hotwired/stimulus"
import { Turbo } from "@hotwired/turbo-rails"

// The exception form: shows what the check and the place chosen would cover, each time one of them changes. Only those
// choices are sent, never the reason. The latest answer wins; without it the form works as well.
export default class extends Controller {
  static targets = ["choice"]
  static values = { url: String }

  async update(event) {
    if (!this.choiceTargets.includes(event.target)) return

    this.request?.abort()
    this.request = new AbortController()
    const chosen = this.choiceTargets.filter((field) => field.type !== "radio" || field.checked)
    const query = new URLSearchParams(chosen.map((field) => [field.name, field.value]))
    try {
      const answer = await fetch(`${this.urlValue}?${query}`, { headers: { Accept: "text/vnd.turbo-stream.html" }, signal: this.request.signal })
      if (answer.ok) Turbo.renderStreamMessage(await answer.text())
    } catch (error) {
      if (error.name !== "AbortError") throw error
    }
  }

  disconnect() {
    this.request?.abort()
  }
}
