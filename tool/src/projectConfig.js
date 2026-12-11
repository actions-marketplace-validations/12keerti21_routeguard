// .routeguard.json in the scanned project: names and paths this project uses that the scan cannot know
import { existsSync, readFileSync } from "node:fs"
import path from "node:path"

const KEYS = ["auth", "role", "public", "capabilityParams", "ignorePaths"]
const FILE = ".routeguard.json"

export function loadProjectConfig(root, file) {
	const at = file ? path.resolve(file) : path.join(root, FILE)
	if (!existsSync(at)) {
		if (file) throw new Error(`${file} not found`)
		return null
	}
	const raw = JSON.parse(readFileSync(at, "utf8"))
	const unknown = Object.keys(raw).filter(k => !KEYS.includes(k) && !k.startsWith("$"))
	if (unknown.length) throw new Error(`${path.basename(at)}: unknown key ${unknown.join(", ")} (known: ${KEYS.join(", ")})`)
	for (const k of KEYS) if (raw[k] !== undefined && !(Array.isArray(raw[k]) && raw[k].every(v => typeof v === "string"))) throw new Error(`${path.basename(at)}: "${k}" must be a list of strings`)
	return {
		file: at,
		auth: new Set(raw.auth ?? []),
		role: new Set(raw.role ?? []),
		public: raw.public ?? [],
		capabilityParams: new Set(raw.capabilityParams ?? []),
		ignorePaths: (raw.ignorePaths ?? []).map(globToRegExp)
	}
}

// packages/ui/** , **/*.test.js , scripts/*.py
export function globToRegExp(glob) {
	const re = glob
		.replace(/[.+^${}()|[\]\\]/g, "\\$&")
		.replace(/\*\*\/?/g, "\0")
		.replace(/\*/g, "[^/]*")
		.replace(/\?/g, "[^/]")
		.replace(/\0/g, ".*")
	return new RegExp(`^${re}$`)
}

// requireSession(…), auth.requireSession, deps.require_session: the name without arguments or owner
const baseName = m => m.replace(/\(.*$/s, "").split(".").at(-1)
const pathPrefix = (route, prefix) => route.path === prefix || route.path.startsWith(prefix.endsWith("/") ? prefix : `${prefix}/`)

export function applyToRoutes(routes, config) {
	if (!config) return routes
	// in place: the arrays carry extra properties (frameworks, pyContext) other code reads
	for (let i = routes.length - 1; i >= 0; i--) if (config.ignorePaths.some(re => re.test(routes[i].file))) routes.splice(i, 1)
	for (const r of routes) {
		const names = r.middleware.map(baseName)
		if (names.some(n => config.role.has(n))) {
			r.role = true
			r.auth = true
		} else if (names.some(n => config.auth.has(n))) r.auth = true
		if (config.public.some(p => pathPrefix(r, p))) Object.defineProperty(r, "declaredPublic", { value: true })
	}
	return routes
}

const params = route => (route.split(" ")[1] ?? "").match(/[:{<](\w+)/g)?.map(p => p.slice(1)) ?? []

// a route the project says is open on purpose has no missing login; a share link is its own key
export function filterFindings(findings, routes, config) {
	if (!config) return findings
	const publicRoutes = new Set(routes.filter(r => r.declaredPublic).map(r => `${r.method} ${r.path}`))
	return findings.filter(f => {
		if (publicRoutes.has(f.route) && ["BOLA", "BFLA", "DATA_EXPOSURE"].includes(f.rule)) return false
		const p = params(f.route ?? "")
		if (f.rule === "BOLA" && p.length && p.every(x => config.capabilityParams.has(x))) return false
		return true
	})
}
