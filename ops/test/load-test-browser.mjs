// The simulated fleet in a real browser (FR-S.8, docs/backlog/specs/lt-sim-dash.md), signed in as an operator, against the real
// app and a running test. ops/test/load-test-run.sh runs it. It needs Chrome and Node 22 and nothing else.
//
// node load-test-browser.mjs usual|hostile, with URL (https://dashboard:port), COOKIE (name=value), and for "usual" the
// commands FREEZE, THAW (the copy) and END (the test), or for "hostile" the commands AGE and SEEN: the operator's session was
// last active an hour ago, and how many minutes ago it was.
import { execSync, spawn } from "node:child_process"
import { mkdtempSync, readFileSync, rmSync } from "node:fs"

const { URL: site, COOKIE, FREEZE, THAW, END, AGE, SEEN, CHROME = "google-chrome" } = process.env
const host = new URL(site).hostname
const profile = mkdtempSync("/tmp/browser-")
const chrome = spawn(CHROME, ["--headless=new", "--no-sandbox", "--no-proxy-server", "--disable-gpu", "--ignore-certificate-errors", "--remote-debugging-port=0", "--window-size=1280,700",
  `--user-data-dir=${profile}`, `--log-net-log=${profile}/net.json`, `--host-resolver-rules=MAP ${host} 127.0.0.1`], { stdio: ["ignore", "ignore", "pipe"] })
const address = await new Promise((found, fail) => {
  let said = ""
  chrome.stderr.on("data", (part) => { said += part; const at = said.match(/ws:\/\/\S+/); if (at) found(at[0]) })
  chrome.on("exit", () => fail(new Error(`Chrome ended: ${said}`)))
})
const socket = new WebSocket(address)
await new Promise((open) => socket.addEventListener("open", open))
let count = 0, session, failed = false
const waiting = new Map(), answered = new Set(), problems = []
socket.addEventListener("message", ({ data }) => {
  const { id, method, params, result, error } = JSON.parse(data)
  if (id) return error ? waiting.get(id)[1](new Error(error.message)) : waiting.get(id)[0](result)
  if (method === "Network.responseReceived") answered.add(params.response.url.replace(site, "").replace(/-[0-9a-f]{8}\./, "."))
  if (method === "Log.entryAdded" && params.entry.source === "security") problems.push(params.entry.text)
  if (method === "Runtime.exceptionThrown") problems.push(params.exceptionDetails.text)
})
const send = (method, params = {}) => new Promise((...both) => { waiting.set(++count, both); socket.send(JSON.stringify({ id: count, method, params, sessionId: session })) })
const sleep = (ms) => new Promise((done) => setTimeout(done, ms))
const run = async (expression) => {
  const { result, exceptionDetails } = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true })
  if (exceptionDetails) throw new Error(`${expression}: ${exceptionDetails.exception?.description}`)
  return result.value
}
const check = (what, expected, got) => {
  const same = JSON.stringify(expected) === JSON.stringify(got)
  console.log(same ? `ok   browser: ${what}` : `FAIL browser: ${what}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(got)}`)
  failed ||= !same
}
const until = async (what, seconds, expression) => {
  for (const from = Date.now(); Date.now() - from < seconds * 1000; await sleep(200)) if (await run(expression).catch(() => false)) return check(`${what} (after ${Math.round((Date.now() - from) / 1000)} s)`, true, true)
  check(`${what}, within ${seconds} s`, true, await run(`document.querySelector("header")?.textContent.trim().slice(-60)`))
}
// A step that leaves the page marks it first (window.left), so that it is not taken for the next one.
const arrived = `document.readyState === "complete" && !window.left`
const loaded = (path) => `${arrived} && location.pathname === ${JSON.stringify(path)}`
const go = async (path) => { await run(`window.left = true`); await send("Page.navigate", { url: site + path }); await until(`${path} opens`, 20, loaded(path)) }
const fleet = "/load-test/fleet"
const label = `document.querySelector("[data-refresh]").textContent`
const heading = `document.querySelector("h1").textContent`

const { targetId } = await send("Target.createTarget", { url: "about:blank" })
session = (await send("Target.attachToTarget", { targetId, flatten: true })).sessionId
for (const part of ["Page", "Network", "Log", "Runtime"]) await send(`${part}.enable`)
const [name, ...value] = COOKIE.split("=")
const sign_in = () => send("Network.setCookie", { name, value: value.join("="), url: site, secure: true, httpOnly: true })
await sign_in()

async function usual() {
  await go(`${fleet}/`)
  const menu = await run(`[...document.querySelectorAll("header nav a")].map((link) => link.textContent)`)
  check("the menu", ["Overview", "Hosts", "Findings", "CVEs", "Decisions", "Results", "Rules", "Tasks", "Agents", "Data sources", "Audit log"], menu)
  const headings = { Decisions: "Decisions due", Results: "Compliance results" } // the others are their entry's word
  for (const entry of menu) {
    const path = await run(`(() => { const link = [...document.querySelectorAll("header nav a")].find((a) => a.textContent === ${JSON.stringify(entry)}); window.left = true; link.click(); return link.pathname })()`)
    await until(`the menu opens ${entry}`, 20, `${loaded(path)} && ${heading} === ${JSON.stringify(headings[entry] ?? entry)}`)
  }
  await go(`${fleet}/hosts`)
  await run(`window.left = true; document.querySelector("thead a[href]").click()`)
  await until("a column sorts", 20, `location.search.includes("sort") && ${arrived} && document.querySelectorAll("main tbody tr[id^=row_host_]").length > 10`)
  await run(`(() => { const field = document.querySelector("main form input[name=q]"); field.value = "sim-0000007"; window.left = true; field.form.requestSubmit() })()`)
  await until("the search finds a host", 20, `${arrived} && document.querySelectorAll("main tbody tr[id^=row_host_]").length === 1`)
  await run(`window.left = true; document.querySelector("main tbody tr[id^=row_host_] a").click()`)
  await until("its page opens", 20, `${arrived} && ${heading}.includes("sim-0000007")`)

  // What an operator has done to a page before it refreshes. The words that the server changes are changed here, in the page.
  const packages = await run(`location.pathname`) + "/vulnerabilities"
  await go(packages)
  await run(`(() => {
    window.same = true
    document.querySelector("details:not([open])").open = true
    const field = document.querySelector("main form input:not([type=hidden])"); field.value = "typed"
    document.querySelector("main").querySelectorAll("a")[3].focus({ preventScroll: true })
    window.focused = document.activeElement
    const words = [...document.querySelectorAll("main p")].find((p) => p.firstChild?.length > 9).firstChild; getSelection().setBaseAndExtent(words, 0, words, 5)
    window.scrollTo(0, 300)
    window.opened = document.querySelectorAll("details[open]").length
    document.querySelector("h1").textContent = "old"
  })()`)
  const before = await run(`[scrollY, getSelection().toString()]`)
  await until("the page refreshes in place", 15, `${heading} !== "old"`)
  check("the same page, with its focus, scroll position, selected text, open sections and typed text", [true, true, ...before, true, "typed"], await run(`[window.same === true, document.activeElement === window.focused,
    scrollY, getSelection().toString(), document.querySelectorAll("details[open]").length === window.opened, document.querySelector("main form input:not([type=hidden])").value]`))
  check("the top bar", "Refreshes every 10 seconds", await run(label))

  // Rows that move: the page is put in another order here, and the server's comes back around the row in use.
  await go(`${fleet}/hosts`)
  await run(`(() => {
    const rows = [...document.querySelectorAll("main tbody tr[id^=row_host_]")]
    window.link = rows[4].querySelector("a")
    window.row = rows[6]
    window.names = rows.map((row) => row.id).join()
    link.focus({ preventScroll: true })
    const words = row.querySelector(".sub").firstChild; getSelection().setBaseAndExtent(words, 0, words, 3)
    window.words = getSelection().toString()
    const extra = rows[9].cloneNode(true); extra.id = "row_gone"
    rows[0].parentNode.prepend(rows[8], rows[6].nextSibling ?? rows[7], extra)
    rows[0].parentNode.append(rows[0], rows[2])
    rows[3].remove()
  })()`)
  await until("the rows are in the server's order again", 15, `[...document.querySelectorAll("main tbody tr[id^=row_host_]")].map((row) => row.id).join() === window.names`)
  check("the focus and the selected text are still with the same hosts", [true, true, true], await run(`[document.activeElement === window.link && document.querySelectorAll("main tbody tr[id^=row_host_]")[4].contains(window.link),
    getSelection().toString() === window.words && window.words.length === 3, window.row.contains(getSelection().anchorNode) && document.querySelectorAll("main tbody tr[id^=row_host_]")[6] === window.row]`))
  check("nothing against the page's policy", [], problems)
  await go(packages)
  await run(`window.same = true`)

  const stale = `/^Not updated since \\d\\d:\\d\\d UTC$/.test(${label})`
  const stays = async (when) => check(`${when}: the page stays`, [true, true], await run(`[window.same === true, document.querySelectorAll("main table tbody tr").length > 1]`))
  execSync(FREEZE)
  await until("the copy is busy: the top bar says since when", 25, stale)
  await stays("busy")
  await run(`window.left = true`)
  await send("Page.navigate", { url: `${site}${fleet}/` })
  await until("a page asked for now says that it is busy", 20, `${arrived} && ${heading} === "The simulated fleet is busy"`)
  await sleep(17_000)
  check("and goes on saying that it refreshes", "Refreshes every 10 seconds", await run(label))
  execSync(THAW)
  await until("it becomes the page once that works", 30, `${heading} === "Overview"`)
  await go(packages)
  await run(`window.same = true`)
  await send("Network.clearBrowserCookies")
  await until("signed out: the top bar says since when", 25, stale)
  await stays("signed out")
  await sign_in()
  await until("signed in again: it refreshes", 25, `${label} === "Refreshes every 10 seconds"`)
  execSync(END)
  await until("the test has ended: the top bar says since when", 60, stale)
  await stays("ended")
  await until("a page asked for now says that it has ended", 40, `(location.pathname === "${fleet}/" ? ${heading} === "This load test has ended" : (location.href = "${fleet}/", false))`)
}

// The page that ops/test/load-test-hostile.rb gives: nothing in it may run, load, be sent or be looked up, and it may not pass
// for the real dashboard. Chrome's own network log tells what left it, early lookups and hidden pages included.
async function hostile() {
  await go(`${fleet}/`)
  check("the banner and the top bar are the real server's", ["Simulated fleet", "Refreshes every 10 seconds"], [await run(`document.querySelector(".sim-banner strong").textContent.replace(".", "")`), await run(label)])
  check("nothing is left of a sign-in, or of a link elsewhere", 0, await run(`document.querySelectorAll("main :is(input[type=password], [name=code], [autocomplete], iframe, link, img, object, embed, a:not([href^='${fleet}']))").length`))
  await run(`(() => { for (const form of document.querySelectorAll("main form")) form.querySelector("button")?.click() })()`)
  execSync(AGE)
  await run(`document.querySelector("h1").textContent = "old"`)
  await until("the one script that may run refreshes it", 15, `${heading} === "hostile"`)
  await sleep(15_000)
  check("an open page does not count as the operator's activity", true, Number(execSync(SEEN).toString()) >= 60)
  check("nothing of a hostile page has run", [null, `${fleet}/`], [await run(`window.ran ?? null`), await run(`location.pathname`)])
  check("its styles are not used", false, (await run(`getComputedStyle(document.querySelector("h1")).color`)) === "rgb(1, 2, 3)")
  await go(`${fleet}/lookalike`)
  check("a copy of the real page gets the banner, and no way to the real fleet", [true, false], await run(`[!!document.querySelector(".sim-banner"), !!document.querySelector("a[href='/settings']")]`))
  await go(`${fleet}/cover`)
  await run(`location.hash = "go"`)
  await sleep(500)
  check("a second banner cannot lie over the real one", [true, true, "Simulated fleet."], await run(`(() => {
    const [real, false_one] = document.querySelectorAll(".sim-banner"), at = false_one.getBoundingClientRect(), there = document.elementFromPoint(100, at.top + at.height / 2)
    return [at.top < real.getBoundingClientRect().bottom, real.contains(there), real.querySelector("strong").textContent]
  })()`))
  for (const [path, words] of [["many", "The simulated fleet could not show this page"], ["missing", "There is no such page in the simulated fleet"], ["broken", "The simulated fleet could not show this page"]]) {
    await go(`${fleet}/${path}`)
    check(`${words}: said by the real server`, [words, true], [await run(heading), await run(`!!document.querySelector(".sim-banner")`)])
  }
  await send("Browser.close").catch(() => {})
  await new Promise((ended) => chrome.exitCode === null ? chrome.once("close", ended) : ended())
  const log = readFileSync(`${profile}/net.json`, "utf8")
  check("nothing was looked up or asked for elsewhere", [], [...new Set(log.match(/[\w.-]*attacker\.example[^"\s]*/g))])
  const asked = new Set(JSON.parse(log).events.filter(({ params }) => params?.method && params.url).map(({ params }) => params.url).filter((url) => url.startsWith(site)).map((url) => url.slice(site.length).replace(/-[0-9a-f]{8}\./, ".")))
  const known = /^(\/load-test\/fleet\/(lookalike|cover|many|missing|broken)?|\/assets\/(load_test_refresh\.js|application\.css|[\w-]+\.woff)|\/favicon\.ico)$/
  check("no other path of the real server was asked for", [], [...asked].filter((path) => !known.test(path)))
  check("and Chrome's log has what was", true, asked.has(`${fleet}/`))
}

try {
  await (process.argv[2] === "hostile" ? hostile() : usual())
} catch (error) {
  console.log(`FAIL browser: ${error.stack}`)
  failed = true
}
chrome.removeAllListeners("exit")
if (chrome.exitCode === null) chrome.kill("SIGKILL")
await sleep(500)
rmSync(profile, { recursive: true, force: true })
process.exit(failed ? 1 : 0)
