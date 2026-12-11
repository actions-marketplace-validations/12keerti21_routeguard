// routeguard learn: show what the scan took each middleware to be, so a person can correct it once
import { existsSync, writeFileSync } from "node:fs"
import path from "node:path"
import { classify } from "./mapper.js"
import { classifyGo } from "./go/mapper.js"
import { classifyPy } from "./py/mapper.js"

// plumbing that says nothing about the caller, whichever language
const PLUMBING = /^<inline>$|^(cors|helmet|morgan|logger|compression|json|urlencoded|static|bodyParser|cookieParser|express\w*|sanitize\w*|request_?logger|\w*Logger|recover\w*|gzip|timeout|requestid|request_?id|csrf\w*|cache\w*|api_view|wraps|staticmethod|classmethod|property)$/i
const SHARE = /^(share|invite|public|link)_?(id|uuid|code|key|token)?$/i

// "Down (in handler)", "auth.required(…)": the bare name
const baseName = m => m.replace(/\(.*$/s, "").trim().split(/\s/)[0].split(".").at(-1)

function verdict(route, name, config) {
	if (config?.role.has(baseName(name))) return "role"
	if (config?.auth.has(baseName(name))) return "auth"
	// judged from its body by the mapper
	if (route.checks?.has(name)) return route.checks.get(name)
	const { auth, role } = route.go ? classifyGo([name]) : route.py ? classifyPy([name], route.method) : classify([name])
	return role ? "role" : auth ? "auth" : "none"
}

export function learn(routes, root, { write = false, config = null } = {}) {
	const names = new Map()
	for (const r of routes) {
		for (const m of r.middleware) {
			const name = baseName(m)
			if (!/^\w+$/.test(name ?? "") || PLUMBING.test(name)) continue
			const entry = names.get(name) ?? { name, routes: 0, as: verdict(r, m, config), example: `${r.method} ${r.path}` }
			entry.routes++
			names.set(name, entry)
		}
	}
	const byVerdict = v => [...names.values()].filter(n => n.as === v).sort((a, b) => b.routes - a.routes)
	const open = routes.filter(r => !r.auth)
	const prefixes = new Map()
	for (const r of open) {
		// /api/v1/account/register groups under /api/v1/account
		const parts = r.path.split("/").filter(Boolean)
		const first = parts.findIndex(x => !/^(api|v\d+(\.\d+)?)$/i.test(x))
		const p = parts.slice(0, first === -1 ? parts.length : first + 1).join("/")
		prefixes.set(p, (prefixes.get(p) ?? 0) + 1)
	}
	const params = new Set(routes.flatMap(r => r.path.match(/[:{<](\w+)/g)?.map(p => p.slice(1)) ?? []))
	const shareParams = [...params].filter(p => SHARE.test(p))

	const list = (title, items, line) => {
		console.log(`\n${title} (${items.length})`)
		for (const i of items.slice(0, 30)) console.log(`  ${line(i)}`)
		if (items.length > 30) console.log(`  … ${items.length - 30} more`)
	}
	console.log(`${routes.length} routes · ${open.length} without a login check${config ? ` · using ${path.relative(root, config.file)}` : ""}`)
	list("Read as login checks", byVerdict("auth"), n => `${n.name}  on ${n.routes} routes`)
	list("Read as role checks", byVerdict("role"), n => `${n.name}  on ${n.routes} routes`)
	list("Not read as a check: add to \"auth\" or \"role\" if it is one", byVerdict("none"), n => `${n.name}  on ${n.routes} routes, e.g. ${n.example}`)
	list("Open routes by path: add the intended ones to \"public\"", [...prefixes].sort((a, b) => b[1] - a[1]), ([p, c]) => `/${p}  ${c} routes`)
	if (shareParams.length) list("Parameters that look like share links (already treated as their own key)", shareParams, p => p)

	if (!write) {
		console.log("\nRun with --write to save a starting .routeguard.json in the project.")
		return
	}
	const file = path.join(root, ".routeguard.json")
	if (existsSync(file)) {
		console.log(`\n${path.relative(process.cwd(), file)} already exists; left as it is.`)
		return
	}
	const starter = {
		$comment: "Names and paths routeguard cannot work out by itself. Move names from $unclassified into auth or role.",
		auth: [],
		role: [],
		public: [],
		capabilityParams: [],
		ignorePaths: [],
		$unclassified: byVerdict("none").map(n => n.name)
	}
	writeFileSync(file, `${JSON.stringify(starter, null, "\t")}\n`)
	console.log(`\nWrote ${path.relative(process.cwd(), file)}.`)
}
