// routeguard setup: two test accounts and some data for the first, made through the app's own routes,
// so check can run without anyone preparing them by hand. Run it against a disposable copy only.
import { randomBytes } from "node:crypto"
import { readFileSync } from "node:fs"
import path from "node:path"
import { listSourceFiles } from "./mapper.js"
import { call } from "./verify.js"

const OK = s => s >= 200 && s < 300
const SIGNUP = /(^|\/)(register|sign-?up|signup|users)$/i
const LOGIN = /(^|\/)(login|log-in|signin|sign-in|sessions?|token|auth)$/i
const TOKEN_KEY = /^(access_?token|auth_?token|token|jwt|id_?token|session_?token|accessToken|authToken)$/i
// fields many sign-up forms ask for; extra ones are usually ignored, and a missing one is named in the error
const NAME_FIELDS = ["username", "email", "name", "alias", "login"]
const PASS_FIELDS = ["password", "pass"]
const CONFIRM_FIELDS = ["password_repeat", "password_confirmation", "passwordConfirm", "confirm_password", "password2"]
const DATA_FIELDS = { name: "routeguard owner record", title: "routeguard owner record", content: "private test content", body: "private test content", description: "routeguard test" }

// the body fields a handler reads, from its own code: request_data.get('book_title'), req.body.title,
// const { name } = req.body, and the properties of a JSON schema it validates against
function handlerText(route, root) {
	if (route.py?.fn?.node) return route.py.fn.node.text
	if (route.go?.fn?.node) return route.go.fn.node.text
	if (route.fn?.body && route.fnPath) return readFileSync(route.fnPath, "utf8").slice(route.fn.start, route.fn.end)
	return ""
}
const schemaCache = new Map()
function schemaFields(name, root) {
	if (schemaCache.has(name)) return schemaCache.get(name)
	let fields = []
	for (const file of [...listSourceFiles(root).filter(f => /\.(py|js|ts)$/.test(f))]) {
		const text = readFileSync(file, "utf8")
		const at = text.search(new RegExp(`\\b${name}\\s*=\\s*\\{`))
		if (at === -1) continue
		const props = text.slice(at, at + 3000).match(/["']?properties["']?\s*:\s*\{([\s\S]*?)\n\s*\}/)
		if (props) fields = [...props[1].matchAll(/["'](\w+)["']\s*:\s*\{/g)].map(m => m[1])
		break
	}
	schemaCache.set(name, fields)
	return fields
}
export function bodyFields(route, root) {
	const text = handlerText(route, root)
	const fields = new Set()
	for (const m of text.matchAll(/\.get\(\s*['"](\w+)['"]/g)) fields.add(m[1])
	for (const m of text.matchAll(/(?:body|data|json|payload|form|request_data)\s*\[\s*['"](\w+)['"]\s*\]/g)) fields.add(m[1])
	for (const m of text.matchAll(/req(?:uest)?\.body\.(\w+)/g)) fields.add(m[1])
	for (const m of text.matchAll(/(?:const|let|var)\s*\{([^}]+)\}\s*=\s*req(?:uest)?\.body/g)) for (const f of m[1].split(",")) fields.add(f.split(":")[0].trim())
	for (const m of text.matchAll(/validate\w*\(\s*\w+\s*,\s*(\w+)\s*\)/g)) schemaFields(m[1], root).forEach(f => fields.add(f))
	return [...fields].filter(f => /^\w+$/.test(f) && !/^(id|user|owner|user_id|owner_id|token|authorization)$/i.test(f))
}
const fieldValue = f => (/(^|_)(count|amount|price|qty|quantity|number|age|year)$|^is_|^has_/i.test(f) ? (/^(is|has)_/i.test(f) ? true : 1) : `routeguard ${f.replace(/_/g, " ")}`)

const json = text => {
	try {
		return JSON.parse(text)
	} catch {
		return null
	}
}

// the first string under a token-like key, and its dotted path: data.access_token
function findToken(value, path = []) {
	if (!value || typeof value !== "object") return null
	for (const [k, v] of Object.entries(value)) {
		if (typeof v === "string" && TOKEN_KEY.test(k) && v.length >= 8) return { path: [...path, k].join("."), value: v }
		const inner = findToken(v, [...path, k])
		if (inner) return inner
	}
	return null
}

// an id the answer gives for what was created: id, uuid, pk, name, slug, or data.id
function findId(value) {
	if (!value || typeof value !== "object") return null
	for (const k of ["id", "uuid", "pk", "name", "slug", "key"]) if (["string", "number"].includes(typeof value[k])) return String(value[k])
	for (const v of Object.values(value)) if (v && typeof v === "object" && !Array.isArray(v)) {
		const inner = findId(v)
		if (inner) return inner
	}
	return null
}

// field names an error message asks for: "'password_repeat' is required", "Missing field `email`"
const askedFor = text => [...new Set([...(text ?? "").matchAll(/["'`]([a-zA-Z_][\w]{1,40})["'`]/g)].map(m => m[1]))]

const identity = (label, run) => {
	const user = `rg${label}${run}`
	return { user, email: `${user}@routeguard.test`, password: `Rg-${randomBytes(9).toString("base64url")}!9` }
}

function signupBody(id, extra = {}) {
	const body = {}
	for (const f of NAME_FIELDS) body[f] = f === "email" ? id.email : id.user
	for (const f of [...PASS_FIELDS, ...CONFIRM_FIELDS]) body[f] = id.password
	return { ...body, ...extra }
}

// try a sign-up route with the common fields, then once more with any field the app said was missing
async function signUp(baseUrl, route, id, timeoutMs) {
	let body = signupBody(id)
	for (let attempt = 0; attempt < 3; attempt++) {
		const r = await call(baseUrl, "POST", route.path, {}, body, timeoutMs)
		if (OK(r.status)) return { ok: true, response: r }
		// LNbits sends everything to /first_install until an admin finishes installing it
		if (r.status >= 300 && r.status < 400 && r.headers.location) return { ok: false, why: `it redirects to ${r.headers.location}; finish the app's own install first` }
		const asked = askedFor(r.text).filter(f => !(f in body))
		if (!asked.length || r.status >= 500) return { ok: false, response: r }
		body = { ...body, ...Object.fromEntries(asked.map(f => [f, /pass|pwd/i.test(f) ? id.password : /mail/i.test(f) ? id.email : id.user])) }
	}
	return { ok: false }
}

// sign in with the first field shape the route accepts; keep the body, so check can sign in again itself
async function signIn(baseUrl, route, id, timeoutMs) {
	const shapes = [
		{ username: id.user, password: id.password },
		{ email: id.email, password: id.password },
		{ username: id.email, password: id.password },
		{ alias: id.user, pass: id.password },
		{ login: id.user, password: id.password },
		{ passwordCredentials: { username: id.user, password: id.password } }
	]
	for (const body of shapes) {
		const r = await call(baseUrl, "POST", route.path, {}, body, timeoutMs)
		if (!OK(r.status)) continue
		const token = findToken(json(r.text))
		// memos (grpc-gateway) sends its session cookie as Grpc-Metadata-Set-Cookie
		const setCookie = Object.entries(r.headers).filter(([k]) => /(^|-)set-cookie$/i.test(k)).map(([, v]) => v).join(", ")
		const cookie = setCookie.split(/,(?=\s*\w+=)/).map(c => c.split(";")[0].trim()).filter(Boolean).join("; ")
		if (token) return { login: { path: route.path, body, token: token.path }, scheme: /^bearer /i.test(token.value) ? "" : undefined, header: { Authorization: `${/^bearer /i.test(token.value) ? "" : "Bearer "}${token.value}` } }
		if (cookie) return { headers: { Cookie: cookie }, header: { Cookie: cookie } }
	}
	return null
}

export async function setup({ routes, baseUrl, root, timeoutMs = 10000, log = () => {} }) {
	const run = randomBytes(3).toString("hex")
	const posts = routes.filter(r => r.method === "POST" && !/[*<]/.test(r.path))
	const signups = posts.filter(r => SIGNUP.test(r.path) && !/[:{]/.test(r.path))
	const logins = posts.filter(r => LOGIN.test(r.path) && !/[:{]/.test(r.path) && !/refresh|logout|verify|reset|forgot/i.test(r.path))
	const notes = []
	const users = {}
	let owner = null
	for (const label of ["owner", "other"]) {
		const id = identity(label, run)
		let made = null
		let why = null
		for (const route of signups) {
			const result = await signUp(baseUrl, route, id, timeoutMs)
			if (result.ok) {
				made = route
				break
			}
			why ??= result.why
		}
		if (!made) {
			notes.push(`could not create the ${label} account through ${signups.map(r => r.path).join(", ") || "any sign-up route (none found)"}${why ? `: ${why}` : ""}; add it to the config by hand`)
			continue
		}
		log(`${label}: signed up through POST ${made.path} as ${id.user}`)
		if (label === "owner") owner = id
		let session = null
		for (const route of logins) {
			session = await signIn(baseUrl, route, id, timeoutMs)
			if (session) break
		}
		if (!session) {
			notes.push(`the ${label} account exists (${id.user}) but no login route accepted it; add its token to the config by hand`)
			continue
		}
		const { header, scheme, ...user } = session
		users[label] = scheme === undefined ? user : { scheme, ...user }
		users[label].$header = header
		log(`${label}: signed in${user.login ? ` through POST ${user.login.path}` : " (session cookie)"}`)
	}

	// records for the owner: each POST to a plain collection that is not about accounts
	const params = {}
	const routeValues = {}
	if (users.owner) {
		const header = users.owner.$header
		const collections = posts.filter(r => !/[:{]/.test(r.path) && !SIGNUP.test(r.path) && !LOGIN.test(r.path) && !/auth|login|logout|password|reset|forgot|verify|otp|2fa|mfa|token|session|upload|import|webhook|callback/i.test(r.path))
		for (const route of collections.slice(0, 20)) {
			// the fields the handler reads, else the common ones
			const read = root ? bodyFields(route, root) : []
			const body = read.length ? Object.fromEntries(read.map(f => [f, fieldValue(f)])) : DATA_FIELDS
			const r = await call(baseUrl, "POST", route.path, header, body, timeoutMs)
			if (!OK(r.status)) continue
			let created = findId(json(r.text))
			// memos answers with a resource name, memos/2dJz…, under a route that already says /memos
			const kind = route.path.split("/").pop()
			if (created?.startsWith(`${kind}/`)) created = created.slice(kind.length + 1)
			// the routes under it that take an id: /books/v1 → /books/v1/{book_title}
			// the routes right under it that take an id: POST /books/v1 → GET /books/v1/{book_title}, …/{book_title}/x
			for (const child of routes) {
				if (!child.path.startsWith(`${route.path}/`)) continue
				const segment = child.path.slice(route.path.length + 1).split("/")[0]
				if (!/^[:{]\w+\}?$/.test(segment)) continue
				const param = segment.replace(/^[:{]|\}$/g, "")
				// the answer's id, or the value sent for that very field: VAmPI answers "Book has been added" and
				// the book is found by the book_title it was given. Only a field the handler reads counts: the
				// common defaults include name, which is not memos' :name
				const value = read.includes(param) ? String(body[param]) : created
				if (value) routeValues[child.path] = { ...routeValues[child.path], [param]: value }
			}
			if (!created && !Object.keys(body).some(f => routes.some(c => c.path.startsWith(`${route.path}/`) && c.path.includes(f)))) continue
			log(`owner: created a record through POST ${route.path}${created ? ` (${created})` : ""}`)
		}
	}
	// /users/{username}/password: the owner's own name, so check tries it as the other user
	if (owner) {
		for (const r of routes) for (const [, p] of r.path.matchAll(/[:{](\w+)/g)) {
			if (/^(username|user_?name|login|alias|handle)$/i.test(p)) params[p] = owner.user
			if (/^e?mail$/i.test(p)) params[p] = owner.email
		}
	}
	for (const u of Object.values(users)) delete u.$header
	return { users, routes: routeValues, params, notes }
}
