// Runtime check: replay routes against a running app as two real users and compare the answers.
// Static analysis says where a check looks missing; this says whether another user really gets in.
import { createHash, generateKeyPairSync, randomUUID, sign } from "node:crypto"
import readline from "node:readline/promises"
import { discoverParams } from "./discover.js"
import { runProbes } from "./probes.js"

const WRITE = new Set(["PUT", "PATCH", "DELETE", "POST"])
const OK = status => status >= 200 && status < 300
// path parameters that name something public rather than pick a private record
// public names: a profile, a blog alias, a collection; the record behind them is meant to be read
const PUBLIC_KEY = /^(username|user_?name|owner|org|org_?name|name|slug|login|handle|alias|collection|blog|lang|locale)$/i
// routes about the caller's own account
const SELF_PATH = /^(\/api(\/v\d+)?)?\/(user|me|my|self|account)(\/|$)/i
const DENIED = status => [401, 403, 404].includes(status)

// "${JUICE_PASSWORD}" in the config reads the environment, so passwords stay out of the file
function expand(value) {
	if (typeof value === "string") return value.replace(/\$\{(\w+)\}/g, (_, name) => process.env[name] ?? "")
	if (Array.isArray(value)) return value.map(expand)
	if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, expand(v)]))
	return value
}

const pick = (object, dotted) => dotted.split(".").reduce((o, k) => o?.[k], object)

// http://host/api/v1 + /repos/x keeps /api/v1; a path that already starts with it is not doubled
export function joinUrl(baseUrl, path) {
	const base = new URL(baseUrl)
	const prefix = base.pathname.replace(/\/$/, "")
	const full = prefix && path.startsWith("/") && path !== prefix && !path.startsWith(`${prefix}/`) ? prefix + path : path
	return new URL(full, base)
}

export async function call(baseUrl, method, path, headers = {}, body, timeoutMs) {
	const form = body instanceof URLSearchParams
	const controller = new AbortController()
	const timer = setTimeout(() => controller.abort(), timeoutMs)
	try {
		const res = await fetch(joinUrl(baseUrl, path), {
			method,
			headers: { accept: "application/json", ...(body ? { "content-type": form ? "application/x-www-form-urlencoded" : "application/json" } : {}), ...headers },
			body: body ? (form ? String(body) : JSON.stringify(body)) : undefined,
			redirect: "manual",
			signal: controller.signal
		})
		const answered = Object.fromEntries(res.headers)
		// 302 to /user/login?next=…: the app's way of refusing a browser, counted as 401
		if (res.status >= 300 && res.status < 400 && /log_?in|sign_?in|auth|account\/login/i.test(answered.location ?? ""))
			return { status: 401, redirectedTo: answered.location, text: await res.text(), headers: answered }
		return { status: res.status, text: await res.text(), headers: answered }
	} catch (error) {
		return { status: 0, text: "", headers: {}, error: error.name === "AbortError" ? "timeout" : error.message }
	} finally {
		clearTimeout(timer)
	}
}

// DPoP (RFC 9449): each user gets its own P-256 key, and every request carries a fresh proof
// signed with it, so apps that bind tokens to a key can be tested too
const base64url = value => Buffer.from(typeof value === "string" ? value : JSON.stringify(value)).toString("base64url")

function dpopKey() {
	const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" })
	const { kty, crv, x, y } = publicKey.export({ format: "jwk" })
	return { privateKey, jwk: { kty, crv, x, y } }
}

export function dpopProof(key, method, htu, accessToken) {
	const header = base64url({ typ: "dpop+jwt", alg: "ES256", jwk: key.jwk })
	const payload = base64url({
		htm: method,
		htu,
		iat: Math.floor(Date.now() / 1000),
		jti: randomUUID(),
		...(accessToken ? { ath: createHash("sha256").update(accessToken).digest("base64url") } : {})
	})
	const signature = sign("sha256", Buffer.from(`${header}.${payload}`), { key: key.privateKey, dsaEncoding: "ieee-p1363" })
	return `${header}.${payload}.${signature.toString("base64url")}`
}

// "{{login_token}}" is a value saved by an earlier login step; "{{prompt:OTP for alice}}" asks in the terminal
async function fillTemplate(value, saved, ask) {
	if (typeof value === "string") {
		let out = value
		for (const [match, inner] of value.matchAll(/\{\{\s*([^}]+?)\s*\}\}/g)) {
			const filled = inner.startsWith("prompt:") ? await ask(inner.slice(7).trim()) : saved[inner]
			if (filled === undefined) throw new Error(`no saved value "${inner}" for the login`)
			out = out.replace(match, filled)
		}
		return out
	}
	if (Array.isArray(value)) return Promise.all(value.map(v => fillTemplate(v, saved, ask)))
	if (value && typeof value === "object") {
		const entries = []
		for (const [k, v] of Object.entries(value)) entries.push([k, await fillTemplate(v, saved, ask)])
		return Object.fromEntries(entries)
	}
	return value
}

async function askInTerminal(label) {
	// a terminal, or a pipe that feeds one answer per line (for runs driven from another program)
	const rl = readline.createInterface({ input: process.stdin, output: process.stderr, terminal: Boolean(process.stdin.isTTY) })
	try {
		return (await rl.question(`${label}: `)).trim()
	} finally {
		rl.close()
	}
}

// a user is fixed headers, or login steps whose last answer holds the token; returns the headers
// for each request (a DPoP user signs a new proof every time)
async function signIn(baseUrl, user, settings, timeoutMs, ask = askInTerminal) {
	if (!user) return null
	if (user.headers) {
		// a JWT among fixed headers can be swapped for a forged copy too
		const token = Object.values(user.headers).map(v => String(v).match(/[\w-]+\.[\w-]+\.[\w-]*/)?.[0]).find(Boolean)
		const headersFor = (method, path, forged) =>
			forged && token ? Object.fromEntries(Object.entries(user.headers).map(([k, v]) => [k, String(v).replace(token, forged)])) : user.headers
		headersFor.token = token
		return headersFor
	}
	const key = user.dpop ? dpopKey() : null
	const origin = String(settings.dpopOrigin ?? baseUrl).replace(/\/+$/, "")
	const htu = path => `${origin}${path.split("?")[0]}`
	const steps = Array.isArray(user.login) ? user.login : [user.login]
	const saved = {}
	let token = null
	for (const step of steps) {
		const method = step.method ?? "POST"
		const body = await fillTemplate(step.body, saved, ask)
		const res = await call(baseUrl, method, step.path, key ? { DPoP: dpopProof(key, method, htu(step.path)) } : {}, body, timeoutMs)
		if (!OK(res.status)) throw new Error(`login step ${step.path} answered ${res.status}: ${res.text.slice(0, 160)}`)
		const answer = JSON.parse(res.text || "{}")
		// a wrong path names what the answer does hold, so the config is quick to fix
		const take = dotted => {
			const value = pick(answer, dotted)
			if (value === undefined) throw new Error(`login step ${step.path}: no "${dotted}" in the answer (it has: ${Object.keys(answer).join(", ")})`)
			return value
		}
		for (const [name, dotted] of Object.entries(step.save ?? {})) saved[name] = take(dotted)
		if (step.token) token = take(step.token)
	}
	if (!token) throw new Error(`login: no step returned a token (set "token" on the last step)`)
	const last = steps.at(-1)
	const scheme = user.scheme ?? last.prefix?.trim() ?? (key ? "DPoP" : "Bearer")
	const header = last.header ?? "Authorization"
	// forged: a probe sends a doctored copy of the token, signed for DPoP like the real one
	// cookie: apps that also read the token from a cookie by this name
	const headersFor = (method, path, forged = token) => ({
		[header]: `${scheme} ${forged}`,
		...(user.cookie ? { Cookie: `${user.cookie}=${forged}` } : {}),
		...(key ? { DPoP: dpopProof(key, method, htu(path), forged) } : {})
	})
	headersFor.token = token
	return headersFor
}

// the same object, by content: ignore key order and timestamps that change between calls
function sameObject(a, b) {
	if (a.text === b.text) return true
	try {
		const strip = value =>
			JSON.stringify(value, (key, v) => (/^(updatedAt|createdAt|timestamp|time|date|requestId|csrf\w*)$/i.test(key) ? undefined : v))
		return strip(JSON.parse(a.text)) === strip(JSON.parse(b.text))
	} catch {
		// an HTML page: each user's form carries its own CSRF token and nonces
		const page = t => t.replace(/(name="csrfmiddlewaretoken"|name="_csrf\w*"|name="authenticity_token"|csrf[-_]?token)[^>]*/gi, "$1").replace(/nonce="[^"]*"/g, "")
		return /<html|<form/i.test(a.text) && page(a.text) === page(b.text)
	}
}

// an answer with nothing in it beyond the ids the request itself sent: { userId, courses: [] }.
// Two such answers being equal proves nothing about access
function carriesData(response, path) {
	let body
	try {
		body = JSON.parse(response.text)
	} catch {
		return response.text.trim().length > 0
	}
	const echoed = new Set(path.split("/").map(decodeURIComponent))
	// { count: 0, next: null, timestamp: "…", results: [] }: a page's own bookkeeping is not data
	const PAGING = /^(count|total\w*|next|previous|prev|page\w*|per_?page|limit|offset|timestamp|time|date|created\w*|updated\w*|has_?more)$/i
	const leaves = []
	const visit = (value, key) => {
		if (key !== undefined && PAGING.test(key)) return
		if (Array.isArray(value)) value.forEach(v => visit(v))
		else if (value && typeof value === "object") Object.entries(value).forEach(([k, v]) => visit(v, k))
		else if (value !== null && value !== "" && value !== 0 && typeof value !== "boolean" && !echoed.has(String(value))) leaves.push(value)
	}
	visit(body)
	return leaves.length > 0
}

function fillPath(route, params, overrides) {
	const own = overrides[`${route.method} ${route.path}`] ?? overrides[route.path] ?? {}
	const missing = []
	const path = route.path.replace(/[:{](\w+)\}?(\([^)]*\))?/g, (_, name) => {
		const value = own[name] ?? params[name]
		if (value === undefined) missing.push(name)
		return encodeURIComponent(value ?? "")
	})
	return { path, missing }
}

// which routes to replay: every route that takes an id (BOLA) and every route a static finding
// called operator-only (BFLA), reads always, writes only when asked
function candidates(routes, findings, allowWrites) {
	const flagged = new Map(findings.map(f => [f.route, f.rule]))
	// LOW: the scan itself thought the route probably fine (a client's config page, a version string)
	const weak = new Set(findings.filter(f => f.severity === "LOW").map(f => f.route))
	const crossParent = new Set(findings.filter(f => /cross-parent/.test(f.owasp ?? "")).map(f => f.route))
	const seen = new Set()
	return routes.filter(r => {
		const key = `${r.method} ${r.path}`
		// ALL (a Go handler that takes any method) is replayed as a read only
		if (seen.has(key) || /[*<]/.test(r.path) || r.method === "OPTIONS" || r.method === "HEAD" || (r.method === "ALL" && !["go", "py"].includes(r.lang))) return false
		if (WRITE.has(r.method) && !allowWrites) return false
		const takesId = /[:{]/.test(r.path)
		const operator = ["BFLA"].includes(flagged.get(key))
		if (!takesId && !operator) return false
		seen.add(key)
		return true
	}).map(r => {
		const key = `${r.method} ${r.path}`
		return { route: r, staticRule: weak.has(key) ? null : (flagged.get(key) ?? null), crossParent: crossParent.has(key) }
	})
}

// owner: the user who owns the ids in the config · other: a second ordinary user · anonymous: no credentials
export async function verify({ routes, findings, baseUrl, config, allowWrites = false, timeoutMs = 10000, ask, probeOptions = {} }) {
	const settings = expand(config)
	const prefix = settings.pathPrefix ?? ""
	const headers = {
		owner: await signIn(baseUrl, settings.users?.owner, settings, timeoutMs, ask),
		other: await signIn(baseUrl, settings.users?.other, settings, timeoutMs, ask)
	}
	if (!headers.owner || !headers.other) throw new Error("the config needs users.owner and users.other")

	// ids the config leaves out are looked up from the app's own list routes, unless "discover": false
	const params = settings.params ?? {}
	let discovered = []
	let perRoute = new Map()
	if (settings.discover !== false) {
		const fetchAs = (who, url) => call(baseUrl, "GET", prefix + url, headers[who]("GET", prefix + url), undefined, timeoutMs)
		;({ perRoute, notes: discovered } = await discoverParams({ routes, known: params, fetchAs }))
	}

	const results = []
	const answers = []
	// a single-page app answers every unknown path with its HTML index page and 200: that page means "not found"
	// Tandoor serves it only to a signed-in user and redirects everyone else, so it is asked for both ways
	const nowhere = `${prefix}/api/routeguard-no-such-page-${Date.now().toString(36)}`
	const fallbacks = [await call(baseUrl, "GET", nowhere, {}, undefined, timeoutMs), await call(baseUrl, "GET", nowhere, headers.owner("GET", nowhere), undefined, timeoutMs)].filter(f => OK(f.status) && /html/i.test(f.headers["content-type"] ?? ""))
	const real = r => (r && OK(r.status) && fallbacks.some(f => sameObject(r, f)) ? { ...r, status: 404, fallback: true } : r)
	const readable = new Set(routes.filter(r => r.method === "GET").map(r => r.path))

	for (const { route, staticRule, crossParent } of candidates(routes, findings, allowWrites)) {
		const found = perRoute.get(route.path) ?? { values: {}, sources: {} }
		const { path, missing } = fillPath(route, { ...found.values, ...params }, settings.routes ?? {})
		const key = `${route.method} ${route.path}`
		if (missing.length) {
			results.push({ route: key, staticRule, verdict: "SKIPPED", reason: `no value for :${missing.join(", :")}` })
			continue
		}
		const body = settings.bodies?.[key]
		// Django and DRF routes end in a slash; without it the request lands on another view or a redirect
		const url = prefix + path + (route.framework === "django" && !path.endsWith("/") ? "/" : "")
		const method = route.method === "ALL" ? "GET" : route.method
		// the owner goes last for writes, so a delete by the other user is not hidden by the owner's own
		// a write is judged by its effect: the owner reads the record before and after the other user's attempt
		const write = WRITE.has(method)
		const canReread = write && readable.has(route.path)
		const before = canReread ? real(await call(baseUrl, "GET", url, headers.owner("GET", url), undefined, timeoutMs)) : null
		const owner = write ? null : real(await call(baseUrl, method, url, headers.owner(method, url), body, timeoutMs))
		const other = real(await call(baseUrl, method, url, headers.other(method, url), body, timeoutMs))
		const after = canReread ? real(await call(baseUrl, "GET", url, headers.owner("GET", url), undefined, timeoutMs)) : null
		const anonymous = real(await call(baseUrl, method, url, {}, body, timeoutMs))
		answers.push({ route, url, owner, other, anonymous })
		let verdict = judge(route, staticRule, owner, other, anonymous, url)
		if (verdict.verdict === "CONFIRMED" && /write was accepted/.test(verdict.reason)) {
			// DeleteByGroup(gid, id) answers 204 and deletes nothing: acceptance alone proves nothing
			if (!canReread) verdict = { verdict: "INCONCLUSIVE", reason: `another user's ${method} was accepted (${other.status}), but there is no read route to see whether anything changed` }
			else if (!OK(before.status)) verdict = { verdict: "INCONCLUSIVE", reason: `the owner could not read the record first (${before.status}): check the ids in the config` }
			else if (method === "DELETE" && !OK(after.status)) verdict = { verdict: "CONFIRMED", reason: "another user deleted the owner's record" }
			else if (method === "DELETE" && sameObject(before, after)) verdict = { verdict: "PROTECTED", reason: `another user's DELETE was answered ${other.status} but the owner's record is still there` }
			// an update is different: memos' PATCH …/attachments with an empty list is the real bug (GHSA-8p44),
			// it just had nothing to remove
			else if (sameObject(before, after)) verdict = { verdict: "INCONCLUSIVE", reason: `another user's ${method} was accepted (${other.status}) but the owner's record did not change; the request may have had nothing to change, so give the record data it would alter, or a body in the config` }
			else verdict = { verdict: "CONFIRMED", reason: `another user changed the owner's record (${method} ${other.status})` }
		}
		// an id the other user can also list may be theirs to read, so reading it proves nothing
		// ids the config gives are the tester's choice; only discovered ones can be shared by accident
		const given = { ...params, ...(settings.routes?.[key] ?? settings.routes?.[route.path] ?? {}) }
		const shared = Object.values(found.sources).filter(d => !d.ownerOnly && !(d.param in given))
		if (verdict.verdict === "CONFIRMED" && /owner's data/.test(verdict.reason) && shared.length)
			verdict = { verdict: "INCONCLUSIVE", reason: `the other user can also list :${shared.map(d => d.param).join(", :")}, so reading it may be allowed; give an id only the owner has` }
		// a fixed id from the config may name a record everyone shares (group 1, "guest"): if the other user's
		// own list at the parent path holds it too, reading it proves nothing
		if (verdict.verdict === "CONFIRMED" && /owner's data/.test(verdict.reason)) {
			const id = decodeURIComponent(url.replace(/\/$/, "").split("/").at(-1))
			const listUrl = url.replace(/\/[^/]+\/?$/, route.framework === "django" ? "/" : "")
			const list = readable.has(route.path.replace(/\/[:{]\w+\}?$/, "")) ? await call(baseUrl, "GET", listUrl, headers.other("GET", listUrl), undefined, timeoutMs) : null
			if (list && OK(list.status) && new RegExp(`"(id|pk|uuid|name)"\\s*:\\s*"?${id.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"?[,}]`).test(list.text))
				verdict = { verdict: "INCONCLUSIVE", reason: `the other user's own list at ${listUrl} holds this id too, so it is likely shared` }
		}
		results.push({ route: key, path: url, staticRule, ...verdict, status: { owner: owner?.status, other: other.status, anonymous: anonymous.status } })
		// cross-parent: the other user keeps the owner's child id but puts their own parent in the URL,
		// where their role holds (users.other.params: { "reponame": "mine", "index": "1" })
		const ownParents = settings.users?.other?.params
		if (crossParent && ownParents) {
			const child = route.path.match(/[:{](\w+)/g).at(-1).slice(1)
			const { path: crossPath } = fillPath(route, { ...found.values, ...params, ...ownParents, [child]: { ...found.values, ...params }[child] }, {})
			const crossUrl = prefix + crossPath
			const crossed = await call(baseUrl, method, crossUrl, headers.other(method, crossUrl), body, timeoutMs)
			const reached = OK(crossed.status) && (WRITE.has(method) || (owner && sameObject(owner, crossed)))
			results.push({
				route: `${key} (cross-parent)`,
				path: crossUrl,
				staticRule,
				verdict: reached ? "CONFIRMED" : OK(crossed.status) ? "INCONCLUSIVE" : "PROTECTED",
				reason: reached
					? "another user reached the owner's record through a parent of their own in the URL"
					: OK(crossed.status) ? "the other user got an answer through their own parent; compare it by hand" : `refused through the other user's own parent (${crossed.status})`,
				status: { other: crossed.status }
			})
		}
	}
	// probe urls carry the prefix, like the answers above
	const fill = route => {
		const { path, missing } = fillPath(route, { ...(perRoute.get(route.path)?.values ?? {}), ...params }, settings.routes ?? {})
		return { path: prefix + path, missing }
	}
	const send = (method, url, headersFor, body) => call(baseUrl, method, url, headersFor, body, timeoutMs)
	const probeContext = { baseUrl, prefix, headers, routes, findings, answers, fill, send, probes: { bodies: settings.bodies, ...probeOptions } }
	results.push(...(await runProbes(probeContext)))
	Object.defineProperty(results, "discovered", { value: discovered })
	return results
}

// CONFIRMED: someone got in who should not · PUBLIC: open to anyone, and the code never asks for a login,
// so it is probably meant to be public · PROTECTED: the second user was refused or got their own data
// /{lang}/config/…: a language or format in the path picks no record
const NOT_AN_ID = /^(lang|language|locale|lng|format|version|api_?version)$/i

function judge(route, staticRule, owner, other, anonymous, path) {
	if (other.error) return { verdict: "INCONCLUSIVE", reason: `request failed: ${other.error}` }
	const takesId = (route.path.match(/[:{](\w+)/g) ?? []).some(p => !NOT_AN_ID.test(p.slice(1)))

	if (OK(anonymous.status) && (!takesId || (owner && OK(owner.status) && sameObject(owner, anonymous)))) {
		// a list or index read with no static finding, or one keyed only by a public name (/packages/{username},
		// /licenses/{name}) that everyone gets alike: the login may be optional. The owner's record by id stays confirmed
		const byPublicName = (route.path.match(/[:{](\w+)/g) ?? []).every(p => PUBLIC_KEY.test(p.slice(1))) && sameObject(owner ?? anonymous, other)
		if (route.auth && !staticRule && !WRITE.has(route.method) && (!takesId || byPublicName))
			return { verdict: "PUBLIC", reason: "answers without credentials although the code seems to ask for a login (optional sign-in?); confirm it is meant to be public" }
		if (route.auth) return { verdict: "CONFIRMED", reason: "the code expects a login, but it answers without any credentials" }
		if (staticRule) return { verdict: "CONFIRMED", reason: "anyone can reach it, with no credentials" }
		return { verdict: "PUBLIC", reason: "open to anyone and the code asks for no login; confirm it is meant to be public" }
	}
	// an operator route that refuses the ordinary user and anonymous callers is protected, whoever the owner is
	if (!takesId && staticRule && DENIED(other.status) && DENIED(anonymous.status))
		return { verdict: "PROTECTED", reason: `an ordinary user was refused (${other.status}), and so was an anonymous caller` }
	if (owner && !OK(owner.status)) return { verdict: "INCONCLUSIVE", reason: `the owner got ${owner.status}: check the ids and paths in the config` }
	// readable with no credentials and the code asks for none, even if the answer varies per viewer
	if (OK(anonymous.status) && !route.auth && !staticRule)
		return { verdict: "PUBLIC", reason: "open to anyone and the code asks for no login; confirm it is meant to be public" }
	if (owner && OK(other.status) && takesId && sameObject(owner, other)) {
		if (!carriesData(owner, path))
			return { verdict: "INCONCLUSIVE", reason: "both users got the same empty answer; give the owner's record some data to compare" }
		return { verdict: "CONFIRMED", reason: "another user got the owner's data" }
	}
	// PUT /user/following/{name}, POST …/login: the caller acts on their own account, so acceptance proves nothing
	if (!owner && OK(other.status) && (SELF_PATH.test(route.path) || /\/(log_?in|sign_?in|token)$/i.test(route.path)))
		return { verdict: "PROTECTED", reason: "the write acts on the caller's own account" }
	if (!owner && OK(other.status)) return { verdict: "CONFIRMED", reason: "another user's write was accepted" }
	if (!takesId && OK(other.status) && staticRule) return { verdict: "CONFIRMED", reason: "an ordinary user reaches this operator route" }
	if (owner && OK(other.status)) return { verdict: "PROTECTED", reason: "another user got different data (likely their own)" }
	// the owner got in and the other user got any 4xx: some apps refuse with 400 rather than 403
	if (DENIED(other.status) || (owner && OK(owner.status) && other.status >= 400 && other.status < 500))
		return { verdict: "PROTECTED", reason: `another user was refused (${other.status})` }
	return { verdict: "INCONCLUSIVE", reason: `another user got ${other.status}` }
}
