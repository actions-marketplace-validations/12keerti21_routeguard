// Routes from recorded browser traffic (a HAR file), for apps whose code is not at hand:
// /api/notes/42 and /api/notes/97 become GET /api/notes/:noteId, and 42 is kept as the owner's id
import { readFileSync } from "node:fs"

const STATIC = /\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|html?|txt|webmanifest)$/i
const ID = /^(\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}|[A-Za-z0-9_-]{20,})$/i
const AUTH_HEADER = /^(authorization|cookie|x-api-key|x-auth-token|dpop)$/i

// notes -> noteId, categories -> categoryId, v1 stays a segment
function paramName(previous, used) {
	const base = (previous ?? "id").replace(/ies$/, "y").replace(/s$/, "").replace(/[^A-Za-z0-9]/g, "")
	let name = /^v\d+$/.test(base) || !base ? "id" : `${base}Id`
	while (used.has(name)) name += "_"
	used.add(name)
	return name
}

export function harRoutes(file, baseUrl) {
	const har = JSON.parse(readFileSync(file, "utf8"))
	const origin = new URL(baseUrl).origin
	const prefix = new URL(baseUrl).pathname.replace(/\/$/, "")
	const byKey = new Map()
	for (const entry of har.log?.entries ?? []) {
		let url
		try {
			url = new URL(entry.request.url)
		} catch {
			continue
		}
		if (url.origin !== origin || STATIC.test(url.pathname)) continue
		const method = entry.request.method.toUpperCase()
		if (method === "OPTIONS" || method === "HEAD") continue
		// pages the browser loaded are not API calls
		const type = entry.response?.content?.mimeType ?? ""
		if (method === "GET" && /html/.test(type)) continue
		let rest = url.pathname
		if (prefix && rest.startsWith(prefix)) rest = rest.slice(prefix.length) || "/"
		const used = new Set()
		const values = {}
		const segments = rest.split("/").map((s, i, all) => {
			if (!ID.test(s)) return s
			const name = paramName(all[i - 1], used)
			values[name] = decodeURIComponent(s)
			return `:${name}`
		})
		const path = `${prefix}${segments.join("/")}`
		const key = `${method} ${path}`
		const signedIn = (entry.request.headers ?? []).some(h => AUTH_HEADER.test(h.name))
		const seen = byKey.get(key)
		if (seen) {
			seen.auth ||= signedIn
			continue
		}
		const route = { method, path, auth: signedIn, role: false, middleware: ["har"], handler: "?", file: "har", line: 0 }
		Object.defineProperty(route, "fn", { value: null })
		// the first id the recording used: the recording user's own record
		Object.defineProperty(route, "recorded", { value: values })
		byKey.set(key, route)
	}
	return [...byKey.values()]
}
