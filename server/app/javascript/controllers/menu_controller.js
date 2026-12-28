import { Controller } from "@hotwired/stimulus"

// Closes the navigation's menus on a page that Turbo brings back with them open (UX-SHELL): the server always renders them
// closed, so one that is open when it connects comes from the copy Turbo kept when the page was left through it. A live
// refresh and the catch-up after a lost connection (live_status_controller.js) morph the page and connect nothing, so a
// menu open on the page stays open.
export default class extends Controller {
  connect() {
    this.element.open = false
  }
}
