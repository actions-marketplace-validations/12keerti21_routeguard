import { test } from "node:test"
import assert from "node:assert/strict"
import { spawnSync } from "node:child_process"
import { mkdtempSync, cpSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import os from "node:os"
import path from "node:path"
import { fileURLToPath } from "node:url"
import { saveObserved, loadObserved, OBSERVED_FILE } from "../src/observed.js"
import { specRoutes } from "../src/spec.js"

const here = path.dirname(fileURLToPath(import.meta.url))
const cli = path.join(here, "../bin/cli.js")
const scan = dir => JSON.parse(spawnSync("node", [cli, dir, "--json", "--all"], { encoding: "utf8" }).stdout)
const temp = () => mkdtempSync(path.join(os.tmpdir(), "routeguard-"))

test("verify's answers are saved, merged with earlier runs, and probes left out", () => {
	const dir = temp()
	try {
		saveObserved(dir, [{ route: "GET /a/:id", verdict: "PROTECTED", status: { owner: 200, other: 403, anonymous: 401 } }], "http://localhost:3000")
		saveObserved(dir, [
			{ route: "GET /b/:id", verdict: "CONFIRMED", status: { owner: 200, other: 200, anonymous: 401 } },
			{ route: "GET /c/:id", verdict: "SKIPPED", reason: "no value" },
			{ route: "GET /", verdict: "CONFIRMED", probe: "CORS", status: {} }
		], "http://localhost:3000")
		const saved = loadObserved(dir)
		assert.deepEqual(Object.keys(saved.routes), ["GET /a/:id", "GET /b/:id"])
		assert.equal(saved.routes["GET /a/:id"].other, 403)
	} finally {
		rmSync(dir, { recursive: true, force: true })
	}
})

test("a later scan reads what the app answered", () => {
	const dir = temp()
	try {
		cpSync(path.join(here, "fixtures/configured"), dir, { recursive: true })
		rmSync(path.join(dir, ".routeguard.json"))
		const before = scan(dir)
		assert.equal(before.routes.find(r => r.path === "/notes/:id").auth, false)
		assert.ok(before.findings.some(f => f.rule === "BOLA" && f.route === "PUT /status/:id"))
		writeFileSync(path.join(dir, OBSERVED_FILE), JSON.stringify({
			at: "2026-11-30T10:00:00.000Z",
			routes: {
				"GET /notes/:id": { verdict: "CONFIRMED", anonymous: 401, other: 200 },
				"PUT /status/:id": { verdict: "PROTECTED", anonymous: 401, other: 403 }
			}
		}))
		const after = scan(dir)
		assert.equal(after.routes.find(r => r.path === "/notes/:id").auth, true, "refused without credentials")
		const notes = after.findings.find(f => f.rule === "BOLA" && f.route === "GET /notes/:id")
		assert.equal(notes.severity, "HIGH")
		assert.match(notes.message, /Confirmed by verify on 2026-11-30/)
		const status = after.findings.find(f => f.rule === "BOLA" && f.route === "PUT /status/:id")
		assert.equal(status.severity, "LOW", "the other user was refused at runtime")
	} finally {
		rmSync(dir, { recursive: true, force: true })
	}
})

test("routes from an OpenAPI file, JSON and YAML, with the spec's base path and security", () => {
	const dir = temp()
	try {
		writeFileSync(path.join(dir, "openapi.json"), JSON.stringify({
			servers: [{ url: "https://api.test/v2" }],
			security: [{ bearer: [] }],
			paths: { "/items/{id}": { get: {}, delete: { security: [] } } }
		}))
		writeFileSync(path.join(dir, "swagger.yaml"), "basePath: /v1\npaths:\n  /orders/{orderId}:\n    get:\n      summary: x\n    put:\n      summary: y\n")
		assert.deepEqual(specRoutes(path.join(dir, "openapi.json")).map(r => [r.method, r.path, r.auth]), [["GET", "/v2/items/:id", true], ["DELETE", "/v2/items/:id", false]])
		assert.deepEqual(specRoutes(path.join(dir, "swagger.yaml")).map(r => [r.method, r.path]), [["GET", "/v1/orders/:orderId"], ["PUT", "/v1/orders/:orderId"]])
	} finally {
		rmSync(dir, { recursive: true, force: true })
	}
})
