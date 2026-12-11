import { readFileSync } from "node:fs"
import { walk, isCallNode, isMemberNode } from "../mapper.js"
import { DB_CALL, DB_WRITE, calleeName, checksBodyCredential, dbCalls, hasRole, readsIdentity, whereOf } from "./handler.js"

// res.sendFile(adminIndex): the admin page itself is public, its actions need the check
const PAGE_ONLY = /^(sendFile|render|redirect|download|readFile|createReadStream)$/

// path segments that name operator-only functions
const SENSITIVE = /(^|\/)(admin|internal|manage|system|config|debug|metrics|logs?|secrets?|backup)(\/|$)/i

const PUBLIC_PROBE = /\/(public|ping|health\w*|healthz|livez|readyz|liveness|readiness|version)$/i

// an API key or basic auth is usually issued to operators only; a user login is not
// words that also name ordinary features (a product's metrics, a record's log) once the caller is signed in
const WEAK = /^(config|metrics|logs?|manage)$/i

function sensitiveSeverity(route, sensitive) {
	// /feature/:id/log: the log of one record, which the record's own checks cover
	if (/[:{]/.test(route.path.slice(0, sensitive.index))) return "LOW"
	// the handler looks at the caller itself (empty answer for anonymous users), so the gap is narrower
	if (route.fn && readsIdentity(route.fn, route)) return "LOW"
	if (/html|page|index|spa|static|view|render/i.test(route.handler)) return "LOW"
	if (route.middleware.some(m => /api.?(key|auth)|basic/i.test(m))) return "LOW"
	if (route.fn && dbCalls(route.fn, DB_CALL).length === 0 && dbCalls(route.fn, PAGE_ONLY).length > 0) return "LOW"
	// GET /rest/admin/application-version, /admin/maintenance/status, /admin/openapi.json: what a client reads to draw itself
	if (route.method === "GET" && /\/(config|configuration|application-configuration|version|application-version|status|openapi\.json|swagger\.json)$/i.test(route.path)) return "LOW"
	// first-run setup: refused once an admin exists
	if (route.middleware.includes("setupOnly")) return "LOW"
	// /system/e2e/…, /mcp-registry/test/seed: test helpers, refused outside a test run
	if (/\/(e2e|test)(\/|$)/i.test(route.path)) return "LOW"
	// /agents/system/:agentId: "system" describes the agents, behind a login, not the operator area
	if (route.auth && /^system$/i.test(sensitive[2]) && route.path.split("/").filter(s => s && !/^(api|rest|v\d+)$/i.test(s))[0]?.toLowerCase() !== "system") return "LOW"
	// /admin/static/*: the admin page's scripts and styles
	if (/\/(static|assets|dist|public)(\/|$)/i.test(route.path)) return "LOW"
	// Prometheus metrics open to anyone: operational data to read, not an action to take
	if (route.method === "GET" && /(^|\/)metrics(\/|$)/i.test(route.path)) return route.auth ? "LOW" : "MEDIUM"
	// GET /api/config, /system/timezones: settings and lists the client reads; a read names no operator action
	if (route.method === "GET" && (WEAK.test(sensitive[2]) || (route.auth && /^system$/i.test(sensitive[2])))) return "LOW"
	if (route.auth && WEAK.test(sensitive[2])) return "MEDIUM"
	return "HIGH"
}

// a permission check in what the handler calls, two calls down: canCreate…, permissions.…, authorize(…)
const RIGHT_CHECK = /^(can[A-Z]\w*|has(Permission|Role|Scope|Access)\w*|check(Permission|Access|Role|Scope)\w*|assert(Can|Permission|Access)\w*|authori[sz]e\w*|require(Permission|Role|Admin|Scope)\w*|ensure(Permission|Role|Can|Admin)\w*)$/
function checksRightBelow(route, fn, file, depth = 0, seen = new Set()) {
	if (!fn?.body || depth > 2 || seen.has(fn)) return false
	seen.add(fn)
	let found = false
	walk(fn.body, n => {
		if (found || !isCallNode(n)) return
		if (RIGHT_CHECK.test(calleeName(n) ?? "")) found = true
		else {
			const target = route.resolve?.(file, n.callee)
			if (target && checksRightBelow(route, target.fn, target.file, depth + 1, seen)) found = true
		}
	})
	return found
}

// API5: a function meant for privileged users is reachable by anyone signed in, or by anyone
export function bfla(route) {
	if (hasRole(route)) return null

	// /system/info/public, /system/ping: a handshake clients call before signing in
	const sensitive = !(route.method === "GET" || route.method === "HEAD" || /\/ping$/.test(route.path)) || !PUBLIC_PROBE.test(route.path) ? route.path.match(SENSITIVE) : null
	// a password in the body guards it (a one-time bootstrap, a confirm-with-password step)
	if (sensitive && route.fn && checksBodyCredential(route.fn)) return null
	// Python: def admin(): check_password_hash(ADMIN_PASSWORD, form.password): the form is the operator's sign-in
	if (sensitive && /check_password|verify_password|compare_digest/.test(route.py?.fn?.node?.text ?? "")) return null
	// Go: if register.RegistrationToken == "" …: a runner or agent registers with a token it was issued
	if (sensitive && /\.\w*(Registration|Join|Agent|Runner|Bootstrap)Token\b|subtle\.ConstantTimeCompare/.test(route.go?.fn?.node?.text ?? "")) return null
	// /admin/maintenance/login: signing in to the operator area is how the operator gets the role
	if (sensitive && /\/(log_?in|sign_?in)$/i.test(route.path)) return null
	if (sensitive) {
		return {
			rule: "BFLA",
			owasp: "API5:2023 Broken Function Level Authorization",
			severity: sensitiveSeverity(route, sensitive),
			route: `${route.method} ${route.path}`,
			where: `${route.file}:${route.line}`,
			message: `"${sensitive[2]}" names an operator function, but the route has ${route.auth ? "no role check" : "no auth or role check"}.`,
			fix: "Add a role check, e.g. router.get(path, [auth, admin], handler), or remove the route from production."
		}
	}

	// a signed-in user creates a record that is not tied to them, so it is shared data,
	// and changing shared data is usually an admin's job (catalogue items, settings)
	// routes with an id in the path are covered by the BOLA rule
	if (!route.auth || route.method === "GET" || /[:{]/.test(route.path) || !route.fn) return null
	// POST /api/v2/public/abuse-reports: a public form
	if (/\/public\//i.test(route.path)) return null
	// completedAuths.delete(state): an in-memory Map, not shared data
	const memory = new Set()
	walk(route.fn.body, n => {
		if (n.type === "VariableDeclarator" && n.id.type === "Identifier" && n.init?.type === "NewExpression" && /^(Map|Set|WeakMap)$/.test(n.init.callee.name)) memory.add(n.id.name)
	})
	const moduleMaps = route.fnPath ? [...readFileSync(route.fnPath, "utf8").matchAll(/(?:const|let|var)\s+(\w+)\s*(?::[^=]+)?=\s*new (?:Map|Set|WeakMap)\b/g)].map(m => m[1]) : []
	moduleMaps.forEach(m => memory.add(m))
	const writes = dbCalls(route.fn, DB_WRITE).filter(w => !(isMemberNode(w.node.callee) && w.node.callee.object.type === "Identifier" && memory.has(w.node.callee.object.name)))
	if (writes.length === 0 || readsIdentity(route.fn, route) || checksBodyCredential(route.fn)) return null
	// security.appendUserId() puts the caller's id in the body the record is built from
	if (route.middleware.some(m => /(append|set|attach|inject|add)_?user/i.test(m))) return null
	// insertMetric(…) → context.permissions.canCreateMetric(): the service checks the right
	if (checksRightBelow(route, route.fn, route.fnPath)) return null

	return {
		rule: "BFLA",
		owasp: "API5:2023 Broken Function Level Authorization",
		severity: "MEDIUM",
		route: `${route.method} ${route.path}`,
		where: whereOf(route, writes[0].line),
		message: `Any signed-in user can ${writes.map(w => w.method).join(", ")} here, and the new record is not tied to them, so this looks like shared data with no role check.`,
		fix: "Add a role check such as [auth, admin], or store the caller as owner (owner: req.user._id) if users should own these records."
	}
}
