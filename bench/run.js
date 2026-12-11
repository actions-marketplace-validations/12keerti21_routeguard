#!/usr/bin/env node
// The benchmark: scan pinned open-source apps and compare with the reviewed findings in expected.json.
//   node bench/run.js                      clone into bench/.cache and compare
//   node bench/run.js --local labs         use existing checkouts (labs/<group>/<name>)
//   node bench/run.js --only gitea         a subset, by id
//   node bench/run.js --update             write the current findings to expected.json, keeping labels
//   node bench/run.js --strict             also fail on findings nobody has reviewed yet
// Fails when a finding labelled "tp" is no longer found.
import { execFileSync, spawnSync } from "node:child_process"
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"

const here = path.dirname(fileURLToPath(import.meta.url))
const cli = path.join(here, "../tool/bin/cli.js")
const args = process.argv.slice(2)
const option = name => (args.includes(name) ? args[args.indexOf(name) + 1] : null)
const corpus = JSON.parse(readFileSync(path.join(here, "corpus.json"), "utf8")).filter(c => !option("--only") || c.id.includes(option("--only")))
const expectedFile = path.join(here, "expected.json")
const expected = existsSync(expectedFile) ? JSON.parse(readFileSync(expectedFile, "utf8")) : {}
const cache = path.resolve(option("--cache") ?? path.join(here, ".cache"))
const local = option("--local") && path.resolve(option("--local"))

function checkout(app) {
	if (local) {
		const [group, name] = app.id.split("/")
		return group === "vulnerable" ? path.join(local, name) : path.join(local, group, name)
	}
	const dir = path.join(cache, app.id.replace("/", "__"))
	if (existsSync(path.join(dir, ".git"))) return dir
	mkdirSync(dir, { recursive: true })
	const git = (...a) => execFileSync("git", a, { cwd: dir, stdio: "ignore" })
	git("init", "-q")
	git("remote", "add", "origin", app.repo)
	git("fetch", "-q", "--depth", "1", "origin", app.commit)
	git("checkout", "-q", "FETCH_HEAD")
	return dir
}

const key = f => `${f.severity} ${f.rule} ${f.route}`
const totals = { tp: 0, fp: 0, unreviewed: 0, lostTp: [], fixedFp: 0, fresh: [] }
const updated = { ...expected }

for (const app of corpus) {
	let dir
	try {
		dir = checkout(app)
	} catch {
		console.log(`! ${app.id}: could not fetch ${app.repo}@${app.commit.slice(0, 8)}`)
		continue
	}
	// --all: the benchmark measures every rule, suspects included
	const run = spawnSync("node", [cli, dir, "--json", "--all"], { encoding: "utf8", maxBuffer: 1 << 28 })
	let result
	try {
		result = JSON.parse(run.stdout)
	} catch {
		console.log(`! ${app.id}: scan failed ${run.stderr.split("\n")[0]}`)
		continue
	}
	const found = new Set(result.findings.filter(f => f.severity !== "LOW").map(key))
	const before = expected[app.id] ?? { routes: 0, findings: {} }
	const lines = []
	for (const [k, label] of Object.entries(before.findings)) {
		if (found.has(k)) totals[label]++
		else if (label === "tp") {
			totals.lostTp.push(`${app.id}: ${k}`)
			lines.push(`  - lost tp  ${k}`)
		} else if (label === "fp") totals.fixedFp++
	}
	for (const k of found) {
		if (before.findings[k]) continue
		totals.fresh.push(`${app.id}: ${k}`)
		lines.push(`  + new      ${k}`)
	}
	if (before.routes && result.routes.length < before.routes * 0.95) lines.push(`  routes ${before.routes} -> ${result.routes.length}`)
	console.log(`${lines.length ? "~" : " "} ${app.id}  ${result.routes.length} routes, ${found.size} findings`)
	lines.forEach(l => console.log(l))
	// keep labels for findings still there; new ones start unreviewed
	updated[app.id] = {
		routes: result.routes.length,
		findings: Object.fromEntries([...found].sort().map(k => [k, before.findings[k] ?? "unreviewed"]))
	}
}

const labelled = totals.tp + totals.fp
console.log(`\ntrue positives found ${totals.tp} · false positives left ${totals.fp} · fixed false positives ${totals.fixedFp} · unreviewed ${totals.unreviewed} · new ${totals.fresh.length}`)
if (labelled) console.log(`precision on reviewed findings: ${((100 * totals.tp) / labelled).toFixed(1)}%`)
if (totals.lostTp.length) console.log(`\nLOST true positives:\n${totals.lostTp.map(l => `  ${l}`).join("\n")}`)

if (args.includes("--update")) {
	writeFileSync(expectedFile, `${JSON.stringify(Object.fromEntries(Object.entries(updated).sort()), null, "\t")}\n`)
	console.log(`\nwrote ${path.relative(process.cwd(), expectedFile)}`)
}
process.exitCode = totals.lostTp.length || (args.includes("--strict") && totals.fresh.length) ? 1 : 0
