// What verify saw the running app answer, kept next to the code so later static scans can use it
import { existsSync, readFileSync, writeFileSync } from "node:fs"
import path from "node:path"

export const OBSERVED_FILE = ".routeguard-observed.json"

export function saveObserved(root, results, baseUrl) {
	const file = path.join(root, OBSERVED_FILE)
	const previous = loadObserved(root)?.routes ?? {}
	const routes = { ...previous }
	for (const r of results) {
		if (r.probe || !r.status || !["CONFIRMED", "PROTECTED", "PUBLIC"].includes(r.verdict)) continue
		routes[r.route] = { verdict: r.verdict, anonymous: r.status.anonymous ?? null, other: r.status.other ?? null }
	}
	const data = {
		$comment: "Written by routeguard verify. Later scans read it: a route refusing anonymous requests counts as signed-in, and verdicts adjust static findings.",
		baseUrl,
		at: new Date().toISOString(),
		routes: Object.fromEntries(Object.entries(routes).sort())
	}
	writeFileSync(file, `${JSON.stringify(data, null, "\t")}\n`)
	return file
}

export function loadObserved(root) {
	const file = path.join(root, OBSERVED_FILE)
	if (!existsSync(file)) return null
	try {
		return JSON.parse(readFileSync(file, "utf8"))
	} catch {
		return null
	}
}

// a route the app refused without credentials has a login, whatever the code looked like
export function applyObservedToRoutes(routes, observed) {
	if (!observed) return routes
	for (const r of routes) {
		const seen = observed.routes[`${r.method} ${r.path}`]
		if (seen && [401, 403].includes(seen.anonymous)) r.auth = true
	}
	return routes
}

// PROTECTED: the other user was refused, so a BOLA or BFLA finding there did not hold
// CONFIRMED: it did, so the finding says so
export function applyObservedToFindings(findings, observed) {
	if (!observed) return findings
	return findings.map(f => {
		const seen = observed.routes[f.route]
		if (!seen || !["BOLA", "BFLA"].includes(f.rule)) return f
		if (seen.verdict === "PROTECTED")
			return { ...f, severity: "LOW", message: `${f.message} verify saw the other user refused (${seen.other}) on ${observed.at.slice(0, 10)}.` }
		if (seen.verdict === "CONFIRMED") return { ...f, severity: "HIGH", message: `${f.message} Confirmed by verify on ${observed.at.slice(0, 10)}.` }
		return f
	})
}
