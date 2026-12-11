// routeguard check: the static findings are suspects; only what the running app confirms is reported as a bug
const SEVERITY = { HIGH: 0, MEDIUM: 1, LOW: 2 }

// confirmed: the app let someone in who should not be · refuted: the app refused them, so the static
// finding did not hold · untested: a static finding the replay could not settle (no id, a write without
// --allow-writes, an app-wide setting)
export function judgeFindings(findings, results) {
	const replays = new Map(results.filter(r => !r.probe).map(r => [r.route, r]))
	const confirmed = results
		.filter(r => r.verdict === "CONFIRMED")
		.map(r => ({ ...r, finding: r.probe ? null : (findings.find(f => f.route === r.route) ?? null) }))
	const refuted = []
	const untested = []
	// a probe that confirmed the same rule settles the static finding too: on its route, or app-wide
	const probed = f => confirmed.some(c => c.probe && c.probe === f.rule && (c.route === f.route || f.route.includes("(app-wide)")))
	for (const f of findings.filter(f => f.severity !== "LOW")) {
		const replay = replays.get(f.route)
		if (replay?.verdict === "CONFIRMED" || probed(f)) continue
		if (replay?.verdict === "PROTECTED" || replay?.verdict === "PUBLIC") refuted.push({ finding: f, replay })
		else untested.push({ finding: f, why: replay ? `${replay.verdict.toLowerCase()}: ${replay.reason}` : untestedWhy(f) })
	}
	untested.sort((a, b) => SEVERITY[a.finding.severity] - SEVERITY[b.finding.severity])
	return { confirmed, refuted, untested }
}

function untestedWhy(f) {
	if (f.route.includes("(app-wide)")) return "an app-wide setting, not a request to replay"
	// the probe leaves sign-up routes alone: every attempt would create an account
	if (f.rule === "RATE_LIMIT" && /register|sign-?up|join|create/i.test(f.route)) return "sign-up routes are not probed, since each attempt would create an account; review by hand"
	if (f.rule === "RATE_LIMIT") return "add --probe-rate-limits to try it"
	if (f.rule === "SSRF") return "add --probe-ssrf to try it"
	if (/^(POST|PUT|PATCH|DELETE) /.test(f.route) && /[:{]/.test(f.route)) return "a write: add --allow-writes on a disposable copy"
	return "not something the replay tests yet; review it by hand"
}

export function printCheck({ confirmed, refuted, untested }) {
	console.log(`CONFIRMED BUGS (${confirmed.length})\n`)
	if (!confirmed.length) console.log("  None: every replayed request was refused or answered as the code intends.\n")
	for (const c of confirmed) {
		console.log(`[CONFIRMED] ${c.probe ? `${c.probe}  ` : ""}${c.route}`)
		if (c.status) console.log(`  owner ${c.status.owner ?? "-"} · other user ${c.status.other} · anonymous ${c.status.anonymous}`)
		console.log(`  ${c.reason}`)
		if (c.finding) console.log(`  ${c.finding.owasp}\n  Code: ${c.finding.where}\n  Fix: ${c.finding.fix}`)
		console.log("")
	}
	console.log(`REFUTED BY THE RUNNING APP (${refuted.length})`)
	for (const r of refuted) console.log(`  ${r.finding.rule} ${r.finding.route}: ${r.replay.reason}`)
	console.log(`\nNOT TESTED, STILL SUSPECT (${untested.length})`)
	for (const u of untested.slice(0, 40)) console.log(`  [${u.finding.severity}] ${u.finding.rule} ${u.finding.route}: ${u.why}`)
	if (untested.length > 40) console.log(`  … ${untested.length - 40} more (--json lists them all)`)
	console.log(`\n${confirmed.length} confirmed · ${refuted.length} refuted · ${untested.length} not tested`)
}
