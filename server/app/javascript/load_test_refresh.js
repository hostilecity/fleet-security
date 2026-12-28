// A page of the simulated fleet (FR-S.8, docs/backlog/specs/lt-sim-dash.md) asks for itself again every 10 seconds and changes
// only what differs, in place: focus, scroll position, selected text, open sections and typed text stay. Anything but a page
// of the simulated fleet leaves it as it is, and the top bar says since when. The only script these pages may run.
let fresh = new Date()

function patch(from, to) {
  if (from.isEqualNode(to)) return
  if (from.nodeName !== to.nodeName) return from.replaceWith(to)
  if (from.nodeType !== Node.ELEMENT_NODE) return void (from.nodeValue = to.nodeValue)
  for (const { name } of [...from.attributes]) if (!to.hasAttribute(name) && name !== "open") from.removeAttribute(name)
  for (const { name, value } of to.attributes) if (from.getAttribute(name) !== value && name !== "open") from.setAttribute(name, value)
  const [now, next] = [[...from.childNodes], [...to.childNodes]]
  next.forEach((node, i) => now[i] ? patch(now[i], node) : from.append(node))
  now.slice(next.length).forEach((node) => node.remove())
}

async function refresh() {
  const answer = await fetch(location.href, { redirect: "error", headers: { "X-Load-Test-Refresh": "1" }, signal: AbortSignal.timeout(9_000) })
  const page = new DOMParser().parseFromString(await answer.text(), "text/html")
  if (!answer.ok || !page.querySelector("[data-refresh=page]")) throw new Error("not a page of the simulated fleet")
  for (const part of ["title", "header", "main"]) patch(document.querySelector(part), page.querySelector(part))
  fresh = new Date()
}

function stale() {
  const label = document.querySelector("[data-refresh=page]")
  const words = `Not updated since ${fresh.toISOString().slice(11, 16)} UTC`
  if (label && label.textContent !== words) label.textContent = words
}

setInterval(() => document.hidden || refresh().catch(stale), 10_000)
