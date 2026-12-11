import { test } from "node:test"
import assert from "node:assert/strict"
import http from "node:http"
import path from "node:path"
import { fileURLToPath } from "node:url"
import { mapRoutes } from "../src/mapper.js"
import { setup, bodyFields } from "../src/setup.js"

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "fixtures/setup-app")

test("setup makes two accounts and a record of the owner's through the app's own routes", async () => {
	const accounts = {}
	const notes = []
	const server = http.createServer((req, res) => {
		let raw = ""
		req.on("data", c => (raw += c))
		req.on("end", () => {
			const body = raw ? JSON.parse(raw) : {}
			const send = (status, data) => {
				res.writeHead(status, { "content-type": "application/json" })
				res.end(JSON.stringify(data))
			}
			if (req.url === "/api/register") {
				// a strict form: it names the field it misses
				if (!body.password_confirmation) return send(422, { error: "'password_confirmation' is required" })
				accounts[body.username] = body.password
				return send(201, {})
			}
			if (req.url === "/api/login") return accounts[body.username] === body.password ? send(200, { data: { access_token: `tok-${body.username}` } }) : send(401, {})
			const user = Object.keys(accounts).find(u => req.headers.authorization === `Bearer tok-${u}`)
			if (req.url === "/api/notes" && req.method === "POST") {
				if (!user) return send(401, {})
				if (!body.title) return send(400, {})
				notes.push({ id: notes.length + 1, owner: user, ...body })
				return send(201, { id: notes.length, title: body.title })
			}
			send(404, {})
		})
	})
	await new Promise(resolve => server.listen(0, "127.0.0.1", resolve))
	try {
		const made = await setup({ routes: mapRoutes(root), baseUrl: `http://127.0.0.1:${server.address().port}`, root })
		assert.deepEqual(Object.keys(made.users).sort(), ["other", "owner"])
		assert.equal(made.users.owner.login.path, "/api/login")
		assert.equal(made.users.owner.login.token, "data.access_token", "the token found where the answer keeps it")
		assert.deepEqual(made.routes["/api/notes/:noteId"], { noteId: "1" }, "the created note's id, for the route that reads it")
		assert.equal(notes[0].owner, made.users.owner.login.body.username, "the record belongs to the owner")
		assert.equal(made.params.username, made.users.owner.login.body.username, "the owner's name for /users/:username")
		assert.deepEqual(made.notes, [])
	} finally {
		server.close()
	}
})

test("body fields come from the handler's code", () => {
	const notes = mapRoutes(root).find(r => r.method === "POST" && r.path === "/api/notes")
	assert.deepEqual(bodyFields(notes, root).sort(), ["body", "title"])
})
