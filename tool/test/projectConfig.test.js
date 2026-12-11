import { test } from "node:test"
import assert from "node:assert/strict"
import { execFileSync, spawnSync } from "node:child_process"
import { mkdtempSync, cpSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import os from "node:os"
import path from "node:path"
import { fileURLToPath } from "node:url"
import { globToRegExp } from "../src/projectConfig.js"

const here = path.dirname(fileURLToPath(import.meta.url))
const cli = path.join(here, "../bin/cli.js")
const fixture = path.join(here, "fixtures/configured")
// exit 2 means findings, which these fixtures have
const scan = (dir, ...extra) => JSON.parse(spawnSync("node", [cli, dir, "--json", "--all", ...extra], { encoding: "utf8" }).stdout)

test(".routeguard.json names checks, opens paths, marks share keys and skips files", () => {
	const { routes, findings } = scan(fixture)
	const at = key => routes.find(r => `${r.method} ${r.path}` === key)
	assert.equal(at("GET /notes/:id").auth, true, "gatekeeper is listed under auth")
	assert.equal(at("DELETE /admin/notes/:id").role, true, "hasCapability is listed under role")
	assert.ok(findings.some(f => f.rule === "BOLA" && f.route === "GET /notes/:id"), "a login is not an ownership check")
	assert.ok(!findings.some(f => f.route === "PUT /status/:id" && ["BOLA", "BFLA"].includes(f.rule)), "/status is public on purpose")
	assert.ok(!findings.some(f => f.rule === "BOLA" && f.route === "PUT /s/:slug"), "slug is a capability")
	assert.ok(!routes.some(r => r.file.startsWith("scripts/")), "scripts/** is ignored")
})

test("without the file the same routes have no login, and --rules points at another file", () => {
	const dir = mkdtempSync(path.join(os.tmpdir(), "routeguard-"))
	try {
		cpSync(fixture, dir, { recursive: true })
		rmSync(path.join(dir, ".routeguard.json"))
		const bare = scan(dir)
		assert.equal(bare.routes.find(r => r.path === "/notes/:id").auth, false)
		writeFileSync(path.join(dir, "other.json"), JSON.stringify({ auth: ["gatekeeper"] }))
		assert.equal(scan(dir, "--rules", path.join(dir, "other.json")).routes.find(r => r.path === "/notes/:id").auth, true)
	} finally {
		rmSync(dir, { recursive: true, force: true })
	}
})

test("an unknown key in the file stops the scan", () => {
	const dir = mkdtempSync(path.join(os.tmpdir(), "routeguard-"))
	try {
		writeFileSync(path.join(dir, ".routeguard.json"), JSON.stringify({ guards: ["x"] }))
		const run = spawnSync("node", [cli, dir], { encoding: "utf8" })
		assert.equal(run.status, 1)
		assert.match(run.stderr, /unknown key guards/)
	} finally {
		rmSync(dir, { recursive: true, force: true })
	}
})

test("learn lists checks it could not read and writes a starting file", () => {
	const dir = mkdtempSync(path.join(os.tmpdir(), "routeguard-"))
	try {
		cpSync(fixture, dir, { recursive: true })
		rmSync(path.join(dir, ".routeguard.json"))
		const out = execFileSync("node", [cli, "learn", dir, "--write"], { encoding: "utf8" })
		assert.match(out, /Not read as a check[^\n]*\n(.*\n)*\s+gatekeeper {2}on 3 routes/)
		const written = JSON.parse(readFileSync(path.join(dir, ".routeguard.json"), "utf8"))
		assert.ok(written.$unclassified.includes("gatekeeper"))
		assert.deepEqual(written.auth, [])
		assert.match(execFileSync("node", [cli, "learn", dir, "--write"], { encoding: "utf8" }), /already exists/)
	} finally {
		rmSync(dir, { recursive: true, force: true })
	}
})

test("globs", () => {
	assert.ok(globToRegExp("packages/ui/**").test("packages/ui/src/api/client.js"))
	assert.ok(globToRegExp("**/*.test.js").test("a/b/c.test.js"))
	assert.ok(!globToRegExp("scripts/*.py").test("scripts/sub/x.py"))
})

test("by default the scan reports what the code settles; access control waits for a running copy", () => {
	const facts = JSON.parse(spawnSync("node", [cli, fixture, "--json"], { encoding: "utf8" }).stdout)
	assert.ok(!facts.findings.some(f => f.rule === "BOLA"), "BOLA is a suspect")
	assert.ok(facts.suspects.some(f => f.rule === "BOLA" && f.route === "GET /notes/:id"))
	const plan = JSON.parse(spawnSync("node", [cli, "plan", fixture, "--json"], { encoding: "utf8" }).stdout)
	assert.ok(plan.tests.some(t => t.route === "GET /notes/:id" && /BOLA/.test(t.suspect ?? "")), "the suspect is first in the plan")
	assert.deepEqual(plan.params, ["id", "slug"])
})

test("plan --write leaves a starting verify.json", () => {
	const dir = mkdtempSync(path.join(os.tmpdir(), "routeguard-"))
	try {
		cpSync(fixture, dir, { recursive: true })
		execFileSync("node", [cli, "plan", dir, "--write"], { encoding: "utf8" })
		const config = JSON.parse(readFileSync(path.join(dir, "verify.json"), "utf8"))
		assert.ok(config.users.owner && config.users.other)
		assert.deepEqual(Object.keys(config.params), ["id", "slug"])
	} finally {
		rmSync(dir, { recursive: true, force: true })
	}
})
