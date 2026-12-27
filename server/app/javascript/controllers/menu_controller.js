import { Controller } from "@hotwired/stimulus"

// Closes the narrow navigation's menu before Turbo keeps a copy of the page (UX-SHELL), so going back shows the page and
// not the menu it was left through.
export default class extends Controller {
  close() {
    this.element.open = false
  }
}
