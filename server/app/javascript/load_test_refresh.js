// A page of the simulated fleet (FR-S.8, docs/backlog/specs/lt-sim-dash.md) asks for itself again every 10 seconds and changes
// only what differs, in place: focus, scroll position, selected text, open sections and typed text stay, and stay with the
// same host when rows move. What it inserts is what the real server let through (LoadTest::Markup). Anything but a page of
// the simulated fleet leaves the page as it is, and the top bar says since when. The only script these pages may run.
let fresh = new Date()

// What a row or a section is about: its id, or the first page it links to.
function key(node) {
  if (node.nodeType !== Node.ELEMENT_NODE) return
  return node.id || (/^(TR|LI|DETAILS)$/.test(node.nodeName) && node.querySelector("a[href]")?.getAttribute("href")) || undefined
}

// Whether the focus or the selected text is in it: moving it in the document would lose them.
function held(node) {
  const selection = getSelection()
  return node.contains(document.activeElement) || (!selection.isCollapsed && node.contains(selection.anchorNode))
}

// The nodes there are, by what they are about; those that say it twice, or not at all, by their kind and place.
function sorted(nodes) {
  const all = new Map()
  for (const node of nodes) {
    const name = key(node)
    const one = name !== undefined && !all.has(`=${name}`) ? `=${name}` : node.nodeName
    all.set(one, [...(all.get(one) ?? []), node])
  }
  return all
}

function patchChildren(from, to) {
  const there = sorted(from.childNodes)
  const names = new Map([...sorted(to.childNodes)].flatMap(([name, nodes]) => nodes.map((node) => [node, name])))
  const next = [...to.childNodes].map((node) => {
    const same = there.get(names.get(node))?.shift()
    return same ? patch(same, node) : node
  })
  for (const nodes of there.values()) for (const node of nodes) node.remove()
  let at = from.firstChild
  for (const node of next) {
    // A held node stays where it is, and the others move around it.
    while (at && at !== node && node.parentNode === from && held(node) && !held(at)) {
      const other = at
      at = at.nextSibling
      from.append(other)
    }
    if (at === node) at = at.nextSibling
    else from.insertBefore(node, at)
  }
}

// Makes from like to, and returns what is in the page then.
function patch(from, to) {
  if (from.isEqualNode(to)) return from
  if (from.nodeName !== to.nodeName) {
    from.replaceWith(to)
    return to
  }
  if (from.nodeType !== Node.ELEMENT_NODE) {
    from.nodeValue = to.nodeValue
    return from
  }
  for (const { name } of [...from.attributes]) if (!to.hasAttribute(name) && name !== "open") from.removeAttribute(name)
  for (const { name, value } of to.attributes) if (from.getAttribute(name) !== value && name !== "open") from.setAttribute(name, value)
  patchChildren(from, to)
  return from
}

async function refresh() {
  const answer = await fetch(location.href, { redirect: "error", headers: { "X-Load-Test-Refresh": "1" }, signal: AbortSignal.timeout(9_000) })
  const page = new DOMParser().parseFromString(await answer.text(), "text/html")
  if (!answer.ok || !page.querySelector("header [data-refresh=page]")) throw new Error("not a page of the simulated fleet")
  for (const part of ["title", "header", "main"]) patch(document.querySelector(part), page.querySelector(part))
  fresh = new Date()
}

function stale() {
  const label = document.querySelector("header [data-refresh=page]")
  const words = `Not updated since ${fresh.toISOString().slice(11, 16)} UTC`
  if (label && label.textContent !== words) label.textContent = words
}

setInterval(() => document.hidden || refresh().catch(stale), 10_000)
