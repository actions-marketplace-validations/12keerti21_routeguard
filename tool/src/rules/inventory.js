import { readFileSync } from "node:fs"
import path from "node:path"
import { listSpecFiles } from "../spec.js"

// leftover versions and environments: /v1 next to /v2, /dev, /beta, /old (debug and internal are BFLA's)
// environment names only, near the top of the path: /dev/csrf, /api/test/x. "/stage", "/temp" and
// "/flush/old" are usually feature names
const NON_PROD = /^(dev|develop|development|test|testing|staging|sandbox|deprecated)$/i
const VERSION = /^v\d+$/i

const strength = route => (route.role ? 2 : route.auth ? 1 : 0)
const STRENGTH = ["no auth", "auth", "auth and a role"]
// /api/v1/users/:id and /api/v2/users/:userId are the same endpoint
// one app's /x and another app's /x in the same monorepo are not copies of each other
const shape = route => `${route.rootFile ?? ""} ${shapePath(route)}`
const shapePath = route => `${route.method} ${route.path.split("/").filter(s => !VERSION.test(s)).map(s => (/^[:{]/.test(s) ? ":p" : s.toLowerCase())).join("/")}`

// API9: endpoints nobody tracks, which keep old or weaker rules
export function inventory(routes, root) {
	const findings = []

	// the same endpoint registered more than once, one copy guarded less than another
	const byShape = new Map()
	// only routes whose full path is known: a router mounted inside a function (mountMcp(app)) has no prefix here
	// catch-alls (/{*any}, *) exist in most apps and are not copies of one endpoint
	// a path with an unresolved <part> could be anything, so it is not compared
	for (const r of routes.filter(r => r.anchored && !/[*<]/.test(r.path))) {
		if (!byShape.has(shape(r))) byShape.set(shape(r), [])
		byShape.get(shape(r)).push(r)
	}
	for (const copies of byShape.values()) {
		const distinct = [...new Map(copies.map(r => [`${r.file}:${r.line}`, r])).values()]
		if (distinct.length < 2) continue
		const strongest = distinct.reduce((a, b) => (strength(b) > strength(a) ? b : a))
		for (const weaker of distinct.filter(r => strength(r) < strength(strongest))) {
			// docs and websockets are open in every copy; a websocket signs in with its first message
			if (/(^|\/)(swagger|docs?|openapi(\.json)?|ws|websocket|socket\.io)(\/|$)/i.test(weaker.path)) continue
			// a handler that checks the session or the role itself: validateSession(r), ProjectMember…filter(role=…)
			let own = (weaker.fn?.body && weaker.fnPath ? readFileSync(weaker.fnPath, "utf8").slice(weaker.fn.start, weaker.fn.end) : weaker.py?.fn?.node?.text ?? weaker.go?.fn?.node?.text) ?? ""
			// a DRF viewset's own queryset: get_queryset() filtering owner_id=self.request.user
			if (weaker.py?.cls?.node) own += weaker.py.cls.node.text
			// ToHTTPHandler(deps, legacyHandler.HandleGetTags, …): the method named on the registration line
			if (weaker.go && weaker.root) {
				const line = readFileSync(path.join(weaker.root, weaker.file), "utf8").split("\n")[weaker.line - 1] ?? ""
				let named = ""
				for (const [, name] of line.matchAll(/\.(Handle\w+|\w+Handler)\b/g)) for (const m of weaker.go.ctx.methods.get(name) ?? []) named += m.node.text
				// and the method it hands over to: h.legacyHandler.ApiGetTags(w, r, …)
				for (const [, name] of [...named.matchAll(/\.([A-Z]\w+)\(/g)].slice(0, 8)) for (const m of weaker.go.ctx.methods.get(name) ?? []) named += m.node.text
				own += named
			}
			const checksItself = /session|authenticat|permission|has_perm|is_admin|member|role|validate\w*token|owner_id\s*=\s*(self\.)?request\.user/i.test(own)
			findings.push({
				rule: "SHADOW_ROUTE",
				owasp: "API9:2023 Improper Inventory Management",
				// a signed-in copy may scope records itself (a session API next to an API-key one)
				severity: checksItself ? "LOW" : weaker.auth ? "MEDIUM" : "HIGH",
				route: `${weaker.method} ${weaker.path}`,
				where: `${weaker.file}:${weaker.line}`,
				message: `Another copy of this endpoint (${strongest.file}:${strongest.line}) requires ${STRENGTH[strength(strongest)]}; this one requires ${STRENGTH[strength(weaker)]}, so callers can go around the check.`,
				fix: "Remove the older or development copy, or give it the same middleware."
			})
		}
	}

	// /dev/..., /beta/..., /old/...
	for (const r of routes) {
		const segment = r.path.split("/").filter(s => s && !/^(api|v\d+)$/i.test(s)).slice(0, 2).find(s => NON_PROD.test(s))
		if (!segment) continue
		findings.push({
			rule: "NON_PROD_ROUTE",
			owasp: "API9:2023 Improper Inventory Management",
			// POST /event-webhooks/test, POST /:id/test: "send a test" is a product feature
			severity: r.auth || (r.method !== "GET" && /\/test$/i.test(r.path)) ? "LOW" : "MEDIUM",
			route: `${r.method} ${r.path}`,
			where: `${r.file}:${r.line}`,
			message: `"/${segment}" looks like a development or retired endpoint that is still mounted.`,
			fix: "Remove it from production builds, or mount it only when NODE_ENV is development."
		})
	}

	// routes the API's own OpenAPI spec does not list
	const spec = listSpecFiles(root)
	if (spec.paths.size > 0) {
		const documented = p => spec.paths.has(p.replace(/:(\w+)/g, ":p").replace(/\{\w+\}/g, ":p").toLowerCase())
		// a spec served under /b2b/v2 describes that API only, not the whole app
		const inScope = r => !spec.basePath || r.path.toLowerCase().startsWith(spec.basePath.toLowerCase())
		const missing = routes.filter(r => inScope(r) && !documented(r.path) && !documented(r.path.slice(spec.basePath.length)))
		const unique = [...new Map(missing.map(r => [`${r.method} ${r.path}`, r])).values()]
		if (unique.length) {
			const [first] = unique
			findings.push({
				rule: "UNDOCUMENTED",
				owasp: "API9:2023 Improper Inventory Management",
				severity: "LOW",
				route: `${unique.length} route${unique.length > 1 ? "s" : ""}`,
				where: `${first.file}:${first.line}`,
				message: `Not in ${spec.files.map(f => path.relative(root, f)).join(", ")}: ${unique.slice(0, 8).map(r => `${r.method} ${r.path}`).join(", ")}${unique.length > 8 ? ", …" : ""}.`,
				fix: "Document the routes or remove them; an endpoint nobody knows about is one nobody reviews.",
				undocumented: unique.map(r => `${r.method} ${r.path}`)
			})
		}
	}
	return findings
}
