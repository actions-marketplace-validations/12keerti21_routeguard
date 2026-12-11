// What the code alone can settle, and what only the running app can.
// Measured on 78 reviewed apps (bench/reviews.json): a missing rate limit, a hard-coded or unchecked
// JWT key, a key in a URL, a server fetch of a client's URL and open CORS are right most of the time;
// object and function level access (BOLA, BFLA) and the rest are right about half the time or less,
// because the check that guards them often sits in code or configuration a scan cannot read.
export const FACT_RULES = new Set(["RATE_LIMIT", "JWT", "SECRET_IN_URL", "SSRF", "CORS", "SECURITY_HEADERS"])

export function split(findings) {
	const facts = findings.filter(f => FACT_RULES.has(f.rule))
	const suspects = findings.filter(f => !FACT_RULES.has(f.rule) && f.severity !== "LOW")
	return { facts, suspects }
}

// a path parameter that picks a record, not a language or a format
const NOT_AN_ID = /^(lang|language|locale|lng|format|version|api_?version)$/i
const paramsOf = route => (route.path.match(/[:{](\w+)/g) ?? []).map(p => p.slice(1)).filter(p => !NOT_AN_ID.test(p))
const WRITE = new Set(["POST", "PUT", "PATCH", "DELETE"])

// the tests check would run: every route that takes an id (another user tries the owner's record), every
// operator route a suspect names (an ordinary user tries it), and the probes the suspects call for
export function testPlan(routes, suspects) {
	const byRoute = new Map(suspects.map(s => [s.route, s]))
	const seen = new Set()
	const tests = []
	for (const r of routes) {
		const key = `${r.method} ${r.path}`
		if (seen.has(key) || /[*<]/.test(r.path) || ["OPTIONS", "HEAD"].includes(r.method)) continue
		const ids = paramsOf(r)
		const suspect = byRoute.get(key)
		if (!ids.length && !(suspect && suspect.rule === "BFLA")) continue
		seen.add(key)
		tests.push({
			route: key,
			kind: ids.length ? "another user asks for the owner's record" : "an ordinary user tries an operator route",
			params: ids,
			write: WRITE.has(r.method),
			suspect: suspect ? `${suspect.rule} (${suspect.severity})` : null
		})
	}
	// suspects first, then reads before writes
	tests.sort((a, b) => Number(!a.suspect) - Number(!b.suspect) || Number(a.write) - Number(b.write))
	const params = [...new Set(tests.flatMap(t => t.params))].sort()
	return { tests, params }
}

// a starting verify.json: two users and a value for each id the plan needs
export function configTemplate(params) {
	return {
		$comment: "Fill in two ordinary test users and ids the owner owns. ${NAME} reads an environment variable. See the README's verify section.",
		users: {
			owner: { login: { path: "/api/login", body: { email: "owner@test.local", password: "${OWNER_PASSWORD}" }, token: "token" } },
			other: { login: { path: "/api/login", body: { email: "other@test.local", password: "${OTHER_PASSWORD}" }, token: "token" } }
		},
		params: Object.fromEntries(params.map(p => [p, ""]))
	}
}
