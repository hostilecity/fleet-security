// The simulated fleet in a real browser (FR-S.8, docs/backlog/specs/lt-sim-dash.md), signed in as an operator, against the real
// app and a running test. ops/test/load-test-run.sh runs it. It needs Chrome and Node 22 and nothing else.
//
// node load-test-browser.mjs usual|hostile, with URL (https://dashboard:port), COOKIE (name=value), and for "usual" the
// commands FREEZE, THAW (the copy) and END (the test).
import { execSync, spawn } from "node:child_process"
import { mkdtempSync, rmSync } from "node:fs"

const { URL: site, COOKIE, FREEZE, THAW, END, CHROME = "google-chrome" } = process.env
const host = new URL(site).hostname
const profile = mkdtempSync("/tmp/browser-")
const chrome = spawn(CHROME, ["--headless=new", "--no-sandbox", "--no-proxy-server", "--disable-gpu", "--ignore-certificate-errors", "--remote-debugging-port=0", "--window-size=1280,700",
  `--user-data-dir=${profile}`, `--host-resolver-rules=MAP ${host} 127.0.0.1`], { stdio: ["ignore", "ignore", "pipe"] })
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
  check("the menu", ["Fleet", "Tasks", "Compliance", "Risk", "Rules", "Data sources", "Agents", "Audit log"], menu)
  for (const entry of menu) {
    const path = await run(`(() => { const link = [...document.querySelectorAll("header nav a")].find((a) => a.textContent === ${JSON.stringify(entry)}); window.left = true; link.click(); return link.pathname })()`)
    await until(`the menu opens ${entry}`, 20, `${loaded(path)} && ${heading} === ${JSON.stringify(entry)}`)
  }
  await go(`${fleet}/`)
  await run(`window.left = true; document.querySelector("thead a[href]").click()`)
  await until("a column sorts", 20, `location.search.includes("sort") && ${arrived} && document.querySelectorAll("tbody tr").length > 10`)
  await run(`(() => { const field = document.querySelector("main form input[name=q]"); field.value = "sim-0000007"; window.left = true; field.form.requestSubmit() })()`)
  await until("the search finds a host", 20, `${arrived} && document.querySelectorAll("tbody tr").length === 1`)
  await run(`window.left = true; document.querySelector("tbody a").click()`)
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
  check("nothing against the page's policy", [], problems)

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
  await until("it becomes the page once that works", 30, `${heading} === "Fleet"`)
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

// The page that ops/test/load-test-hostile.rb gives: nothing in it may run, load or be sent.
async function hostile() {
  await go(`${fleet}/`)
  await sleep(2000)
  await run(`(() => { for (const form of document.querySelectorAll("main form")) form.querySelector("button").click() })()`)
  await sleep(12_000)
  check("nothing of a hostile page has run", ["hostile", undefined, `${fleet}/`], [await run(heading), await run(`window.ran`), await run(`location.pathname`)])
  const extra = [...answered].filter((path) => ![`${fleet}/`, "/assets/load_test_refresh.js", "/favicon.ico"].includes(path))
  check("no other path was asked, here or elsewhere", [], extra)
  check("its styles are not used", false, (await run(`getComputedStyle(document.querySelector("h1")).color`)) === "rgb(1, 2, 3)")
  check("the one script that may run has refreshed it", "Refreshes every 10 seconds", await run(label))
  check("the policy stopped what it tried", true, problems.length > 5)
}

try {
  await (process.argv[2] === "hostile" ? hostile() : usual())
} catch (error) {
  console.log(`FAIL browser: ${error.stack}`)
  failed = true
}
chrome.removeAllListeners("exit")
chrome.kill("SIGKILL")
await sleep(500)
rmSync(profile, { recursive: true, force: true })
process.exit(failed ? 1 : 0)
