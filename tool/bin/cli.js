#!/usr/bin/env node
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs"
import os from "node:os"
import path from "node:path"
import { mapRoutes } from "../src/mapper.js"
import { toSarif } from "../src/sarif.js"
import { bola } from "../src/rules/bola.js"
import { bfla } from "../src/rules/bfla.js"
import { massAssignment } from "../src/rules/massAssignment.js"
import { ssrf } from "../src/rules/ssrf.js"
import { rateLimit } from "../src/rules/rateLimit.js"
import { dataExposure } from "../src/rules/dataExposure.js"
import { misconfig } from "../src/rules/misconfig.js"
import { inventory } from "../src/rules/inventory.js"
import { businessFlow } from "../src/rules/businessFlow.js"
import { consumption } from "../src/rules/consumption.js"
import { userListing } from "../src/rules/userListing.js"
import { verify } from "../src/verify.js"
import { mapGoRoutes } from "../src/go/mapper.js"
import { GO_RULES } from "../src/go/rules.js"
import { goAppRules } from "../src/go/app.js"
import { mapPyRoutes } from "../src/py/mapper.js"
import { PY_RULES } from "../src/py/rules.js"
import { pyAppRules } from "../src/py/app.js"
import { loadProjectConfig, applyToRoutes, filterFindings } from "../src/projectConfig.js"
import { learn } from "../src/learn.js"
import { loadObserved, saveObserved, applyObservedToRoutes, applyObservedToFindings } from "../src/observed.js"
import { specRoutes } from "../src/spec.js"
import { harRoutes } from "../src/har.js"
import { judgeFindings, printCheck } from "../src/check.js"
import { split, testPlan, configTemplate } from "../src/plan.js"
import { setup } from "../src/setup.js"

const RULES = [bola, bfla, massAssignment, dataExposure, ssrf, rateLimit, businessFlow, userListing]
// Go handlers get their own code checks; the path-only checks are shared
const RULES_GO = [...GO_RULES, bfla, rateLimit, businessFlow, userListing]
const RULES_PY = [...PY_RULES, bfla, rateLimit, businessFlow, userListing]
const PY_FIX = {
	RATE_LIMIT: "Add a limiter keyed on the caller and the account, e.g. Flask-Limiter, slowapi or DRF throttle classes, on this route.",
	BUSINESS_FLOW: "Limit per account and per device (Flask-Limiter, slowapi, DRF throttling), add a captcha or a queue for the flow, and alert on bursts.",
	BFLA: "Add a role check (an admin-only decorator, dependency or permission class), or remove the route from production.",
	NON_PROD_ROUTE: "Remove it from production builds, or register it only when DEBUG or a development setting is on."
}
// the shared checks suggest Express middleware; Go apps get Go advice
const GO_FIX = {
	RATE_LIMIT: "Add a limiter keyed on the caller and the account, e.g. golang.org/x/time/rate or a middleware such as ulule/limiter, on this route.",
	BUSINESS_FLOW: "Limit per account and per device, add a captcha or a queue for the flow, and alert on bursts.",
	BFLA: "Add a role-checking middleware to the route, or remove it from production builds.",
	NON_PROD_ROUTE: "Remove it from production builds, or register it only when a debug setting is on."
}

const SEVERITIES = ["LOW", "MEDIUM", "HIGH"]

// process.exit() drops what is still buffered for a pipe, which cut large --json output short
const finish = code => process.stdout.write("", () => process.exit(code))

// routeguard verify <dir> --base-url … --config …: replay the routes against a running app
// routeguard check <dir> --base-url … --config …: scan, replay, and report only what the app confirms
const checking = process.argv[2] === "check"
const verifying = process.argv[2] === "verify" || checking
// routeguard learn <dir>: what the scan worked out about this project, to confirm in .routeguard.json
const learning = process.argv[2] === "learn"
// routeguard plan <dir>: the requests check would make, and a starting config for them
const planning = process.argv[2] === "plan"
// routeguard setup <dir> --base-url …: two test accounts and the first one's records, made through the app
const settingUp = process.argv[2] === "setup"
const args = process.argv.slice(verifying || learning || planning || settingUp ? 3 : 2)
const VALUE_FLAGS = new Set(["--fail-on", "--base-url", "--config", "--canary-host", "--rules", "--openapi", "--har"])
const option = name => {
	const i = args.indexOf(name)
	return i === -1 ? null : args[i + 1]
}
const json = args.includes("--json")
const sarif = args.includes("--sarif")
// --fail-on HIGH: exit 2 only for findings at or above that severity (default LOW: any finding)
const failOn = (option("--fail-on") ?? "LOW").toUpperCase()
const target = args.find((a, i) => !a.startsWith("--") && !VALUE_FLAGS.has(args[i - 1]))
// verify with no code: the routes come from recorded traffic or a spec
const codeless = verifying && !target && Boolean(option("--har") || option("--openapi"))

if ((!target && !codeless) || !SEVERITIES.includes(failOn) || (verifying && (!option("--base-url") || !option("--config")))) {
	console.error("Usage: routeguard <project-dir> [--json | --sarif] [--fail-on LOW|MEDIUM|HIGH] [--rules <.routeguard.json>]")
	console.error("       routeguard learn <project-dir> [--write]")
	console.error("       routeguard plan <project-dir> [--write]: the live tests check would run, and a starting verify.json")
	console.error("       routeguard setup <project-dir> --base-url <url> [--config <file>]: make two test accounts and data, write the config")
	console.error("       --all shows suspects too (access control the code alone cannot settle), as findings")
	console.error("       routeguard check <project-dir> --base-url <url> --config <file.json> [--allow-writes]: only bugs the running app confirms")
	console.error("       verify also takes --save-observed (keep what the app answered for later scans), --openapi <spec> (add the routes a spec lists)")
	console.error("       and --har <recording.har> (add the routes and ids in recorded traffic); with either, the project dir may be left out")
	console.error("       routeguard verify <express-project-dir> --base-url <url> --config <file.json> [--allow-writes] [--probe-rate-limits] [--probe-ssrf [--canary-host <host>]] [--json]")
	process.exit(1)
}

// Go advice, and a lower severity for operator routes that exist only when a setting turns them on
function goAdvice(route, f) {
	const out = GO_FIX[f.rule] ? { ...f, fix: GO_FIX[f.rule] } : f
	if (route.conditional && ["BFLA", "NON_PROD_ROUTE"].includes(f.rule) && f.severity !== "LOW")
		return { ...out, severity: "LOW", message: `${out.message} It is registered only when ${route.conditional} holds.` }
	return out
}
function pyAdvice(route, f) {
	const out = PY_FIX[f.rule] ? { ...f, fix: PY_FIX[f.rule] } : f
	if (route.py.conditional && ["BFLA", "NON_PROD_ROUTE"].includes(f.rule) && f.severity !== "LOW")
		return { ...out, severity: "LOW", message: `${out.message} It is registered only when ${route.py.conditional} holds.` }
	return out
}
const scanDir = codeless ? mkdtempSync(path.join(os.tmpdir(), "routeguard-")) : path.resolve(target)
let project
try {
	project = loadProjectConfig(scanDir, option("--rules"))
} catch (e) {
	console.error(`error: ${e.message}`)
	process.exit(1)
}
const jsRoutes = applyToRoutes(mapRoutes(scanDir), project)
const goRoutes = applyToRoutes(await mapGoRoutes(scanDir), project)
const pyRoutes = applyToRoutes(await mapPyRoutes(scanDir), project)
// what an earlier verify saw the running app do
const observed = loadObserved(scanDir)
const routes = applyObservedToRoutes([...jsRoutes, ...goRoutes, ...pyRoutes], observed)
if (learning) {
	learn(routes, scanDir, { write: args.includes("--write"), config: project })
	// nothing below runs: exit once the output is flushed
	await new Promise(() => finish(0))
}
// NestJS services and modules import @nestjs too; its controllers are read as decorator routes
// Koa and Fastify routes are read too; hapi and the rest are not
const READ = ["express", "decorators", "koa", "fastify"]
const other = Object.entries(jsRoutes.frameworks).filter(([f]) => !READ.includes(f) && !(f === "nestjs" && jsRoutes.frameworks.decorators)).sort((a, b) => b[1] - a[1])
const readable = READ.reduce((n, f) => n + (jsRoutes.frameworks[f] ?? 0), 0)
if (goRoutes.length === 0 && pyRoutes.length === 0 && other.length && other[0][1] > readable)
	console.error(`warning: this looks like a ${other[0][0]} app (${other[0][1]} files, ${jsRoutes.frameworks.express ?? 0} using Express). routeguard reads Express, Koa, Fastify, Go and Python routes only, so these results are unreliable.`)
const suppressed = (route, finding) => route.ignored === "all" || route.ignored?.has(finding.rule)
// a router mounted twice reports the same code twice
const seen = new Set()
const root = scanDir
const findings = filterFindings([
	...jsRoutes.flatMap(r => RULES.map(rule => rule(r)).filter(f => f && !suppressed(r, f))),
	...goRoutes.flatMap(r => RULES_GO.map(rule => rule(r)).filter(f => f && !suppressed(r, f)).map(f => goAdvice(r, f))),
	...pyRoutes.flatMap(r => RULES_PY.map(rule => rule(r)).filter(f => f && !suppressed(r, f)).map(f => pyAdvice(r, f))),
	// checks that look at the app as a whole, not one route
	...inventory(routes, root).map(f => (!jsRoutes.length && (goRoutes.length ? GO_FIX : pyRoutes.length ? PY_FIX : {})[f.rule] ? { ...f, fix: (goRoutes.length ? GO_FIX : PY_FIX)[f.rule] } : f)),
	...(jsRoutes.length || (!goRoutes.length && !pyRoutes.length) ? [...misconfig(root), ...consumption(root)] : []),
	...(goRoutes.length ? goAppRules(goRoutes) : []),
	...(pyRoutes.length ? pyAppRules(pyRoutes) : [])
].filter(f => !seen.has(`${f.rule} ${f.route} ${f.where}`) && seen.add(`${f.rule} ${f.route} ${f.where}`)), routes, project)
	.map(f => applyObservedToFindings([f], observed)[0])

function printReport() {
	const mark = ok => (ok ? "✅" : "❌")
	const rows = routes.map(r => [r.method, r.path, r.middleware.join(", ") || "-", mark(r.auth), mark(r.role), `${r.file}:${r.line}`])
	const header = ["METHOD", "PATH", "MIDDLEWARE", "AUTH", "ROLE", "WHERE"]
	const widths = header.map((h, i) => Math.max(h.length, ...rows.map(r => r[i].length)))
	const line = cells => cells.map((c, i) => c.padEnd(widths[i])).join("  ")

	console.log(line(header))
	console.log(widths.map(w => "-".repeat(w)).join("  "))
	rows.forEach(r => console.log(line(r)))

	const noAuth = routes.filter(r => !r.auth).length
	console.log(`\n${routes.length} routes · ${noAuth} without an auth check · ${routes.filter(r => !r.role).length} without a role check`)

	console.log(`\nFINDINGS (${shown.length})${showAll ? "" : ": what the code alone settles"}\n`)
	for (const f of shown) {
		console.log(`[${f.severity}] ${f.rule}  ${f.route}  (${f.where})`)
		console.log(`  ${f.owasp}`)
		console.log(`  ${f.message}`)
		console.log(`  Fix: ${f.fix}\n`)
	}
	if (!showAll && suspects.length) {
		const byRule = Object.entries(suspects.reduce((m, f) => ({ ...m, [f.rule]: (m[f.rule] ?? 0) + 1 }), {}))
		console.log(`TO TEST ON A RUNNING COPY (${suspects.length} suspects: ${byRule.map(([r, n]) => `${n} ${r}`).join(", ")})`)
		console.log("  Access control that the code alone cannot settle. routeguard plan lists the requests,")
		console.log("  routeguard check replays them as two users and reports only what the app confirms.")
		console.log("  --all lists them here as findings.")
	}
}

function printVerification(results) {
	if (results.discovered?.length) {
		console.log("Ids found from the app's own lists:")
		for (const d of results.discovered)
			console.log(`  :${d.param} = ${d.value}  (${d.from}${d.ownerOnly ? ", the owner's only" : ", also visible to the other user"})`)
		console.log("")
	}
	const order = { CONFIRMED: 0, INCONCLUSIVE: 1, PUBLIC: 2, PROTECTED: 3, SKIPPED: 4 }
	const sorted = [...results].filter(r => !r.probe).sort((a, b) => order[a.verdict] - order[b.verdict])
	for (const r of sorted) {
		const codes = r.status ? `owner ${r.status.owner ?? "-"} · other ${r.status.other} · anonymous ${r.status.anonymous}` : ""
		const agreement =
			r.verdict === "CONFIRMED" && r.staticRule ? "static finding confirmed"
			: r.verdict === "CONFIRMED" ? "missed by static analysis"
			: r.verdict === "PROTECTED" && r.staticRule ? `static ${r.staticRule} not reproduced`
			: ""
		console.log(`[${r.verdict}] ${r.route}${codes ? `  (${codes})` : ""}`)
		console.log(`  ${r.reason}${agreement ? ` · ${agreement}` : ""}`)
	}
	const probes = [...results].filter(r => r.probe).sort((a, b) => order[a.verdict] - order[b.verdict])
	if (probes.length) console.log("\nProbes:")
	for (const r of probes) console.log(`[${r.verdict}] ${r.probe}  ${r.route}\n  ${r.reason}`)
	const count = verdict => sorted.filter(r => r.verdict === verdict).length
	console.log(`\n${sorted.length} routes replayed, ${probes.length} probes · ${count("CONFIRMED")} confirmed · ${count("PUBLIC")} public · ${count("PROTECTED")} protected · ${count("INCONCLUSIVE")} inconclusive · ${count("SKIPPED")} skipped`)
}

// what the code alone settles is reported; access control is a suspect until a running copy confirms it
const { facts, suspects } = split(findings)
const showAll = args.includes("--all")
const shown = showAll ? findings : facts
const exitCode = shown.some(f => SEVERITIES.indexOf(f.severity) >= SEVERITIES.indexOf(failOn)) ? 2 : 0

if (settingUp) {
	if (!option("--base-url")) {
		console.error("routeguard setup needs --base-url <url of a disposable test copy>")
		process.exit(1)
	}
	const file = path.resolve(option("--config") ?? path.join(root, "verify.json"))
	if (existsSync(file) && !args.includes("--force")) {
		console.error(`${path.relative(process.cwd(), file)} already exists; pass --force to replace it, or --config <other file>`)
		process.exit(1)
	}
	const made = await setup({ routes, baseUrl: option("--base-url"), root, log: line => console.log(line) })
	const config = { $comment: "Made by routeguard setup against a disposable copy. Check the ids before running check.", users: made.users, params: made.params, routes: made.routes }
	if (Object.keys(made.users).length === 2) {
		writeFileSync(file, `${JSON.stringify(config, null, "\t")}\n`)
		console.log(`\nWrote ${path.relative(process.cwd(), file)}: ${Object.keys(made.routes).length} routes with an id of the owner's. Next: routeguard check ${target} --base-url ${option("--base-url")} --config ${path.relative(process.cwd(), file)}`)
	}
	for (const note of made.notes) console.log(`note: ${note}`)
	await new Promise(() => finish(Object.keys(made.users).length === 2 ? 0 : 1))
}

if (planning) {
	const { tests, params } = testPlan(routes, suspects)
	if (json) console.log(JSON.stringify({ tests, params }, null, 2))
	else {
		console.log(`${tests.length} requests to replay as two users${tests.some(t => t.suspect) ? `, ${tests.filter(t => t.suspect).length} of them on routes the scan suspects` : ""}:\n`)
		for (const t of tests.slice(0, 60)) console.log(`  ${t.route.padEnd(56)} ${t.write ? "write " : "read  "} ${t.suspect ? `suspect: ${t.suspect}` : ""}`)
		if (tests.length > 60) console.log(`  … ${tests.length - 60} more (--json lists them all)`)
		console.log(`\nIds the config needs (or the app's own lists supply): ${params.join(", ") || "none"}`)
		if (args.includes("--write")) {
			const file = path.join(root, "verify.json")
			if (existsSync(file)) console.log(`\n${path.relative(process.cwd(), file)} already exists; left as it is.`)
			else {
				writeFileSync(file, `${JSON.stringify(configTemplate(params), null, "\t")}\n`)
				console.log(`\nWrote ${path.relative(process.cwd(), file)}: fill in two test users, then run routeguard check.`)
			}
		} else console.log("Run with --write for a starting verify.json, then: routeguard check <dir> --base-url <url> --config verify.json")
	}
	await new Promise(() => finish(0))
}

if (verifying) {
	const config = JSON.parse(readFileSync(path.resolve(option("--config")), "utf8"))
	// a framework the scan cannot read: the spec still names the routes to replay
	const known = new Set(routes.map(r => `${r.method} ${r.path}`))
	const fromSpec = option("--openapi") ? specRoutes(path.resolve(option("--openapi"))).filter(r => !known.has(`${r.method} ${r.path}`)) : []
	fromSpec.forEach(r => known.add(`${r.method} ${r.path}`))
	const fromHar = option("--har") ? harRoutes(path.resolve(option("--har")), option("--base-url")).filter(r => !known.has(`${r.method} ${r.path}`)) : []
	// the recording user's own ids fill the routes, unless the config names them
	for (const r of fromHar) if (Object.keys(r.recorded).length) config.routes = { [r.path]: r.recorded, ...config.routes }
	const results = await verify({ routes: [...routes, ...fromSpec, ...fromHar], findings, baseUrl: option("--base-url"), config,
		allowWrites: args.includes("--allow-writes"),
		probeOptions: {
			rateLimits: args.includes("--probe-rate-limits"),
			ssrf: args.includes("--probe-ssrf"),
			canaryHost: option("--canary-host") ?? config.canaryHost
		}
	})
	const verdicts = checking ? judgeFindings(findings, results) : null
	if (checking && json) console.log(JSON.stringify(verdicts, null, 2))
	else if (checking) printCheck(verdicts)
	else if (json) console.log(JSON.stringify(results, null, 2))
	else printVerification(results)
	if (args.includes("--save-observed") && !codeless) {
		const file = saveObserved(root, results, option("--base-url"))
		if (!json) console.log(`\nSaved what the app answered to ${path.relative(process.cwd(), file)}; later scans use it.`)
	}
	finish(results.some(r => r.verdict === "CONFIRMED") ? 2 : 0)
} else if (json) {
	console.log(JSON.stringify(showAll ? { routes, findings } : { routes, findings: shown, suspects }, null, 2))
	finish(exitCode)
} else if (sarif) {
	const { version } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"))
	console.log(JSON.stringify(toSarif(shown, version), null, 2))
	finish(exitCode)
} else {
	printReport()
	finish(exitCode)
}
