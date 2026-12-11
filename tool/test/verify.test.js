import { test, before, after } from "node:test"
import assert from "node:assert/strict"
import http from "node:http"
import { createHash, createPublicKey, verify as verifySignature } from "node:crypto"
import { execFile } from "node:child_process"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import os from "node:os"
import path from "node:path"
import { fileURLToPath } from "node:url"
import { verify, joinUrl } from "../src/verify.js"

// a tiny app with one route of each kind; tokens "token-a" (owner of note 1) and "token-b"
const TOKENS = { "Bearer token-a": "a", "Bearer token-b": "b" }
const NOTES = { 1: { id: 1, owner: "a", text: "a's note" } }
const REPOS = { ra: "a", rb: "b" }
const REPO_NOTES = { 5: { repo: "ra" } }

const server = http.createServer((req, res) => {
	const user = TOKENS[req.headers.authorization]
	const send = (status, body) => {
		res.writeHead(status, { "content-type": "application/json" })
		res.end(JSON.stringify(body))
	}
	const [, , id] = req.url.split("/")
	if (req.method === "POST" && req.url === "/login") {
		let raw = ""
		req.on("data", chunk => (raw += chunk))
		req.on("end", () => {
			const { name } = JSON.parse(raw)
			send(200, { auth: { token: `token-${name}` } })
		})
		return
	}
	if (req.url.startsWith("/leaky/")) return user ? send(200, NOTES[id]) : send(401, {})
	if (req.url.startsWith("/scoped/")) return user ? (NOTES[id]?.owner === user ? send(200, NOTES[id]) : send(404, {})) : send(401, {})
	if (req.url.startsWith("/open/")) return send(200, { id, title: "public" })
	if (req.url.startsWith("/forgot-auth/")) return send(200, NOTES[id])
	if (req.url.startsWith("/achievements/")) return user ? send(200, { userId: id, courses: [], paths: [] }) : send(401, {})
	// a repository owner can delete any note through their own repository; /safe/ checks the note's repository
	const repoNote = req.url.match(/^\/repos\/(\w+)\/(notes|safe)\/(\d+)$/)
	if (req.method === "DELETE" && repoNote) {
		const [, repo, kind, noteId] = repoNote
		if (REPOS[repo] !== user) return send(404, {})
		if (kind === "safe" && REPO_NOTES[noteId]?.repo !== repo) return send(404, {})
		return send(204, {})
	}
	if (req.method === "PUT" && req.url.startsWith("/user/following/")) return user ? send(204, {}) : send(401, {})
	if (req.url === "/admin/stats") return user ? send(200, { users: 2, at: Date.now() }) : send(401, {})
	if (req.url === "/admin/protected") return user === "a" ? send(200, {}) : send(403, {})
	// a Django-style form page: a fresh CSRF token on every load, a redirect to the login page when refused
	const page = () => {
		res.writeHead(200, { "content-type": "text/html" })
		res.end(`<html><form><input type="hidden" name="csrfmiddlewaretoken" value="${Math.random()}">Default gym</form></html>`)
	}
	const toLogin = () => {
		res.writeHead(302, { location: `/en/user/login?next=${req.url}` })
		res.end()
	}
	if (req.url === "/en/config/open/edit") return page()
	if (req.url === "/en/config/locked/edit") return toLogin()
	send(404, {})
})

let baseUrl
before(async () => {
	await new Promise(resolve => server.listen(0, "127.0.0.1", resolve))
	baseUrl = `http://127.0.0.1:${server.address().port}`
})
after(() => server.close())

const route = (method, path, auth = true, role = false) => ({ method, path, auth, role })
const routes = [
	route("GET", "/leaky/:id"),
	route("GET", "/scoped/:id"),
	route("GET", "/open/:id", false),
	route("GET", "/forgot-auth/:id"),
	route("GET", "/admin/stats"),
	route("GET", "/admin/protected"),
	route("GET", "/needs/:other"),
	route("GET", "/achievements/:id"),
	route("DELETE", "/leaky/:id")
]
const findings = [
	{ rule: "BFLA", route: "GET /admin/stats" },
	{ rule: "BFLA", route: "GET /admin/protected" }
]
const config = {
	users: {
		owner: { headers: { authorization: "Bearer token-a" } },
		other: { login: { path: "/login", body: { name: "b" }, token: "auth.token" } }
	},
	params: { id: "1" }
}

const run = async (options = {}) => {
	const results = await verify({ routes, findings, baseUrl, config, ...options })
	return Object.fromEntries(results.map(r => [r.route, r]))
}

test("another user reading the owner's record is confirmed", async () => {
	const results = await run()
	assert.equal(results["GET /leaky/:id"].verdict, "CONFIRMED")
	assert.match(results["GET /leaky/:id"].reason, /another user got the owner's data/)
})

test("a record the second user cannot read is protected", async () => {
	assert.equal((await run())["GET /scoped/:id"].verdict, "PROTECTED")
})

test("a route the code leaves open is public, not a finding", async () => {
	assert.equal((await run())["GET /open/:id"].verdict, "PUBLIC")
})

test("an operator route the scan rated LOW is not confirmed when an ordinary user reaches it", async () => {
	const results = await verify({ routes, findings: [{ rule: "BFLA", severity: "LOW", route: "GET /admin/stats" }], baseUrl, config })
	assert.notEqual(results.find(r => r.route === "GET /admin/stats").verdict, "CONFIRMED")
})

test("a route whose code expects a login but answers anonymously is confirmed", async () => {
	assert.match((await run())["GET /forgot-auth/:id"].reason, /expects a login/)
})

test("an operator route an ordinary user reaches is confirmed, even when its answer changes per call", async () => {
	const results = await run()
	assert.equal(results["GET /admin/stats"].verdict, "CONFIRMED")
	assert.equal(results["GET /admin/protected"].verdict, "PROTECTED")
})

test("two identical empty answers are inconclusive, not a leak", async () => {
	const result = (await run())["GET /achievements/:id"]
	assert.equal(result.verdict, "INCONCLUSIVE")
	assert.match(result.reason, /same empty answer/)
})

test("a route with a parameter the config does not fill is skipped", async () => {
	assert.equal((await run())["GET /needs/:other"].verdict, "SKIPPED")
})

test("writes are replayed only when allowed", async () => {
	assert.equal((await run())["DELETE /leaky/:id"], undefined)
})

// a DPoP app: a two-step login (password, then a code), tokens bound to the client's key

const bound = new Map()
const checkProof = (req, path, accessToken) => {
	const [h, p, s] = String(req.headers.dpop ?? "").split(".")
	if (!s) return null
	const header = JSON.parse(Buffer.from(h, "base64url"))
	const payload = JSON.parse(Buffer.from(p, "base64url"))
	const key = createPublicKey({ key: header.jwk, format: "jwk" })
	const ok = verifySignature("sha256", Buffer.from(`${h}.${p}`), { key, dsaEncoding: "ieee-p1363" }, Buffer.from(s, "base64url"))
	if (!ok || header.typ !== "dpop+jwt" || payload.htm !== req.method || payload.htu !== `https://app.example${path}`) return null
	if (accessToken && payload.ath !== createHash("sha256").update(accessToken).digest("base64url")) return null
	return `${header.jwk.x}.${header.jwk.y}`
}
const dpopServer = http.createServer((req, res) => {
	let raw = ""
	req.on("data", c => (raw += c))
	req.on("end", () => {
		const send = (status, body) => {
			res.writeHead(status, { "content-type": "application/json" })
			res.end(JSON.stringify(body))
		}
		const body = raw ? JSON.parse(raw) : {}
		if (req.url === "/auth/login") return send(200, { data: { login_token: `lt-${body.email}` } })
		if (req.url === "/auth/login/verify") {
			const jkt = checkProof(req, req.url)
			if (!jkt || body.otp !== "123456") return send(401, {})
			const token = `at-${body.login_token}`
			bound.set(token, jkt)
			return send(200, { data: { access_token: token } })
		}
		const [scheme, token] = String(req.headers.authorization ?? "").split(" ")
		const jkt = scheme === "DPoP" ? checkProof(req, req.url, token) : null
		if (!jkt || bound.get(token) !== jkt) return send(401, {})
		send(200, { note: 1, text: "a's note" })
	})
})

test("DPoP users sign in through a two-step login and send a valid proof on every request", async () => {
	await new Promise(resolve => dpopServer.listen(0, "127.0.0.1", resolve))
	const url = `http://127.0.0.1:${dpopServer.address().port}`
	const login = email => ({
		dpop: true,
		login: [
			{ path: "/auth/login", body: { email, password: "x" }, save: { lt: "data.login_token" } },
			{ path: "/auth/login/verify", body: { login_token: "{{lt}}", otp: "{{prompt:code}}" }, token: "data.access_token" }
		]
	})
	const asked = []
	try {
		const results = await verify({
			routes: [{ method: "GET", path: "/notes/:id", auth: true, role: false }],
			findings: [],
			baseUrl: url,
			config: { dpopOrigin: "https://app.example", users: { owner: login("a"), other: login("b") }, params: { id: "1" } },
			ask: async label => (asked.push(label), "123456")
		})
		assert.deepEqual(asked, ["code", "code"])
		assert.deepEqual(results[0].status, { owner: 200, other: 200, anonymous: 401 })
		assert.equal(results[0].verdict, "CONFIRMED")
	} finally {
		dpopServer.close()
	}
})

test("a cross-parent finding is replayed with the other user's own parent in the URL", async () => {
	const crossRoutes = [route("DELETE", "/repos/:repo/notes/:id"), route("DELETE", "/repos/:repo/safe/:id"), route("PUT", "/user/following/:name")]
	const crossFindings = [
		{ rule: "BOLA", route: "DELETE /repos/:repo/notes/:id", owasp: "API1:2023 Broken Object Level Authorization (cross-parent)" },
		{ rule: "BOLA", route: "DELETE /repos/:repo/safe/:id", owasp: "API1:2023 Broken Object Level Authorization (cross-parent)" }
	]
	const crossConfig = {
		users: {
			owner: { headers: { authorization: "Bearer token-a" } },
			other: { headers: { authorization: "Bearer token-b" }, params: { repo: "rb" } }
		},
		params: { repo: "ra", id: "5", name: "a" }
	}
	const results = Object.fromEntries((await verify({ routes: crossRoutes, findings: crossFindings, baseUrl, config: crossConfig, allowWrites: true })).map(r => [r.route, r]))
	assert.equal(results["DELETE /repos/:repo/notes/:id"].verdict, "PROTECTED", "the other user is refused on the owner's repository")
	assert.equal(results["DELETE /repos/:repo/notes/:id (cross-parent)"].verdict, "CONFIRMED", "but reaches the note through their own")
	assert.equal(results["DELETE /repos/:repo/notes/:id (cross-parent)"].path, "/repos/rb/notes/5")
	assert.equal(results["DELETE /repos/:repo/safe/:id (cross-parent)"].verdict, "PROTECTED")
	assert.equal(results["PUT /user/following/:name"].verdict, "PROTECTED", "following someone acts on the caller's own account")
})

test("a base URL with a path keeps it, without doubling it", () => {
	assert.equal(joinUrl("http://h/api/v1", "/repos/x").href, "http://h/api/v1/repos/x")
	assert.equal(joinUrl("http://h/api/v1", "/api/v1/repos/x").href, "http://h/api/v1/repos/x")
	assert.equal(joinUrl("http://h", "/repos/x").href, "http://h/repos/x")
})

test("verify replays the routes an OpenAPI file lists and saves what the app answered", async () => {
	const dir = mkdtempSync(path.join(os.tmpdir(), "routeguard-"))
	try {
		writeFileSync(path.join(dir, "openapi.json"), JSON.stringify({ security: [{ bearer: [] }], paths: { "/leaky/{id}": { get: {} }, "/scoped/{id}": { get: {} } } }))
		writeFileSync(path.join(dir, "verify.json"), JSON.stringify({ ...config, discover: false }))
		const cli = path.join(path.dirname(fileURLToPath(import.meta.url)), "../bin/cli.js")
		// async: the test server answers on this same event loop
		await new Promise(resolve => execFile("node", [cli, "verify", dir, "--base-url", baseUrl, "--config", path.join(dir, "verify.json"), "--openapi", path.join(dir, "openapi.json"), "--save-observed"], resolve))
		const saved = JSON.parse(readFileSync(path.join(dir, ".routeguard-observed.json"), "utf8"))
		assert.equal(saved.routes["GET /leaky/:id"].verdict, "CONFIRMED")
		assert.equal(saved.routes["GET /scoped/:id"].verdict, "PROTECTED")
		assert.equal(saved.routes["GET /scoped/:id"].anonymous, 401)
	} finally {
		rmSync(dir, { recursive: true, force: true })
	}
})

test("with no code, verify takes routes and the owner's ids from a browser recording", async () => {
	const dir = mkdtempSync(path.join(os.tmpdir(), "routeguard-"))
	try {
		const entry = (url, mimeType = "application/json") => ({
			request: { method: "GET", url: `${baseUrl}${url}`, headers: [{ name: "Authorization", value: "Bearer token-a" }] },
			response: { status: 200, content: { mimeType } }
		})
		writeFileSync(path.join(dir, "session.har"), JSON.stringify({ log: { entries: [entry("/leaky/1"), entry("/scoped/1"), entry("/main.js", "text/javascript"), entry("/", "text/html")] } }))
		const { params, ...rest } = config
		writeFileSync(path.join(dir, "verify.json"), JSON.stringify({ ...rest, discover: false }))
		const cli = path.join(path.dirname(fileURLToPath(import.meta.url)), "../bin/cli.js")
		const stdout = await new Promise(resolve => execFile("node", [cli, "verify", "--base-url", baseUrl, "--config", path.join(dir, "verify.json"), "--har", path.join(dir, "session.har"), "--json"], (err, out) => resolve(out)))
		const results = Object.fromEntries(JSON.parse(stdout).map(r => [r.route, r]))
		assert.equal(results["GET /leaky/:leakyId"].verdict, "CONFIRMED", "id 1 taken from the recording")
		assert.equal(results["GET /scoped/:scopedId"].verdict, "PROTECTED")
		assert.ok(!Object.keys(results).some(k => k.includes("main.js")), "static files are not routes")
	} finally {
		rmSync(dir, { recursive: true, force: true })
	}
})

test("check sorts static findings by what the running app did", async () => {
	const { judgeFindings } = await import("../src/check.js")
	const findings = [
		{ rule: "BOLA", severity: "HIGH", route: "GET /leaky/:id", where: "a.js:1", owasp: "API1", fix: "scope it" },
		{ rule: "BOLA", severity: "MEDIUM", route: "GET /scoped/:id", where: "a.js:2" },
		{ rule: "JWT", severity: "HIGH", route: "(app-wide)", where: "a.js:3" },
		{ rule: "BOLA", severity: "LOW", route: "GET /low/:id", where: "a.js:4" }
	]
	const results = [
		{ route: "GET /leaky/:id", verdict: "CONFIRMED", reason: "another user got the owner's data" },
		{ route: "GET /scoped/:id", verdict: "PROTECTED", reason: "the other user was refused" },
		{ route: "GET /", probe: "CORS", verdict: "CONFIRMED", reason: "echoes the origin" }
	]
	const { confirmed, refuted, untested } = judgeFindings(findings, results)
	assert.deepEqual(confirmed.map(c => [c.route, c.finding?.rule ?? null]), [["GET /leaky/:id", "BOLA"], ["GET /", null]])
	assert.deepEqual(refuted.map(r => r.finding.route), ["GET /scoped/:id"])
	assert.deepEqual(untested.map(u => u.finding.route), ["(app-wide)"], "LOW findings are not suspects")
})

test("routeguard check reports only what the app confirms", async () => {
	const dir = mkdtempSync(path.join(os.tmpdir(), "routeguard-"))
	try {
		writeFileSync(path.join(dir, "openapi.json"), JSON.stringify({ security: [{ bearer: [] }], paths: { "/leaky/{id}": { get: {} }, "/scoped/{id}": { get: {} } } }))
		writeFileSync(path.join(dir, "verify.json"), JSON.stringify({ ...config, discover: false }))
		const cli = path.join(path.dirname(fileURLToPath(import.meta.url)), "../bin/cli.js")
		const { code, stdout } = await new Promise(resolve => execFile("node", [cli, "check", "--base-url", baseUrl, "--config", path.join(dir, "verify.json"), "--openapi", path.join(dir, "openapi.json"), "--json"], (err, out) => resolve({ code: err?.code ?? 0, stdout: out })))
		const { confirmed } = JSON.parse(stdout)
		assert.deepEqual(confirmed.filter(c => !c.probe).map(c => c.route), ["GET /leaky/:id"])
		assert.equal(code, 2, "exit 2 when a bug is confirmed")
	} finally {
		rmSync(dir, { recursive: true, force: true })
	}
})

test("a form page any visitor opens is confirmed, one that redirects everyone to the login page is protected", async () => {
	const pages = [route("GET", "/{lang}/config/open/edit", false), route("GET", "/{lang}/config/locked/edit", false)]
	const results = await verify({
		routes: pages,
		findings: pages.map(r => ({ rule: "BFLA", route: `${r.method} ${r.path}` })),
		baseUrl,
		config: { ...config, params: { lang: "en" }, discover: false }
	})
	const by = Object.fromEntries(results.filter(r => !r.probe).map(r => [r.route, r]))
	assert.equal(by["GET /{lang}/config/open/edit"].verdict, "CONFIRMED", "{lang} picks no record, and the CSRF token is not data")
	assert.equal(by["GET /{lang}/config/locked/edit"].verdict, "PROTECTED", "302 to /user/login counts as a refusal")
	assert.equal(by["GET /{lang}/config/locked/edit"].status.other, 401)
})

// Homebox's shapes: a delete scoped to the caller's group that answers 204 either way, and a web app
// that serves its index page for every unknown path
test("a write is judged by what it did, and a catch-all page is not a route", async () => {
	const notes = {}
	const server = http.createServer((req, res) => {
		const user = TOKENS[req.headers.authorization]
		const send = (status, body, type = "application/json") => {
			res.writeHead(status, { "content-type": type })
			res.end(typeof body === "string" ? body : JSON.stringify(body))
		}
		const [, kind, id] = req.url.split("/")
		if (kind === "scoped" || kind === "leaky") {
			if (!user) return send(401, {})
			const note = notes[`${kind}/${id}`]
			if (req.method === "GET") return note && note.owner === user ? send(200, note) : send(404, {})
			if (req.method === "DELETE") {
				if (kind === "leaky" || note?.owner === user) delete notes[`${kind}/${id}`]
				return send(204, "")
			}
		}
		send(200, "<!DOCTYPE html><html><body>app</body></html>", "text/html")
	})
	after(() => server.close())
	await new Promise(resolve => server.listen(0, "127.0.0.1", resolve))
	notes["scoped/1"] = { id: 1, owner: "a", text: "a's note" }
	notes["leaky/1"] = { id: 1, owner: "a", text: "a's note" }
	const routes = [route("GET", "/scoped/:id"), route("DELETE", "/scoped/:id"), route("GET", "/leaky/:id"), route("DELETE", "/leaky/:id"), route("GET", "/debug/pprof", false)]
	const results = await verify({
		routes,
		findings: [{ rule: "BFLA", route: "GET /debug/pprof" }],
		baseUrl: `http://127.0.0.1:${server.address().port}`,
		config: { users: { owner: { headers: { authorization: "Bearer token-a" } }, other: { headers: { authorization: "Bearer token-b" } } }, params: { id: "1" }, discover: false },
		allowWrites: true
	})
	const by = Object.fromEntries(results.filter(r => !r.probe).map(r => [r.route, r]))
	assert.equal(by["DELETE /scoped/:id"].verdict, "PROTECTED", "204, but the owner's note is still there")
	assert.equal(by["DELETE /leaky/:id"].verdict, "CONFIRMED", "204, and the owner's note is gone")
	assert.notEqual(by["GET /debug/pprof"].verdict, "CONFIRMED", "the same index page any unknown path gets")
})

// Tandoor's shapes: Django routes end in a slash, the app's page answers any unknown path for a signed-in
// user, actions return an empty page to everyone, and a built-in record (group 1) is everyone's
test("Django slashes, a signed-in catch-all, empty pages and shared records are not leaks", async () => {
	const server = http.createServer((req, res) => {
		const user = TOKENS[req.headers.authorization]
		const json = (status, body) => {
			res.writeHead(status, { "content-type": "application/json" })
			res.end(JSON.stringify(body))
		}
		if (!user) return json(403, {})
		if (req.url === "/api/recipe/1/") return user === "a" ? json(200, { id: 1, name: "a's soup" }) : json(404, {})
		if (req.url === "/api/recipe/1/protecting/") return json(200, { count: 0, next: null, timestamp: String(Math.random()), results: [] })
		if (req.url === "/api/group/1/") return json(200, { id: 1, name: "guest" })
		if (req.url === "/api/group/") return json(200, [{ id: 1, name: "guest" }])
		if (req.url === "/api/secret/1/") return json(200, { id: 1, text: "a's secret" })
		if (req.url === "/api/secret/") return json(200, user === "a" ? [{ id: 1 }] : [])
		res.writeHead(200, { "content-type": "text/html" })
		res.end("<!DOCTYPE html><html><body>app</body></html>")
	})
	after(() => server.close())
	await new Promise(resolve => server.listen(0, "127.0.0.1", resolve))
	const django = (method, path) => ({ method, path, auth: true, role: false, framework: "django" })
	const results = await verify({
		routes: [django("GET", "/api/recipe/{pk}"), django("GET", "/api/recipe/{pk}/protecting"), django("GET", "/api/group/{pk}"), django("GET", "/api/group"), django("GET", "/api/secret/{pk}"), django("GET", "/api/secret")],
		findings: [],
		baseUrl: `http://127.0.0.1:${server.address().port}`,
		config: { users: { owner: { headers: { authorization: "Bearer token-a" } }, other: { headers: { authorization: "Bearer token-b" } } }, params: { pk: "1" }, discover: false }
	})
	const by = Object.fromEntries(results.filter(r => !r.probe).map(r => [r.route, r.verdict]))
	assert.equal(by["GET /api/recipe/{pk}"], "PROTECTED", "asked with the slash, not the app page behind /api/recipe/1")
	assert.equal(by["GET /api/recipe/{pk}/protecting"], "INCONCLUSIVE", "two empty pages")
	assert.equal(by["GET /api/group/{pk}"], "INCONCLUSIVE", "the other user's own list holds group 1")
	assert.equal(by["GET /api/secret/{pk}"], "CONFIRMED", "only the owner lists it, and the other user reads it")
})
