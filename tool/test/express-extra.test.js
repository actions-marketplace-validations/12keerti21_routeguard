import { test } from "node:test"
import assert from "node:assert/strict"
import path from "node:path"
import { fileURLToPath } from "node:url"
import { mapRoutes } from "../src/mapper.js"
import { bola } from "../src/rules/bola.js"
import { bfla } from "../src/rules/bfla.js"
import { misconfig } from "../src/rules/misconfig.js"
import { userListing } from "../src/rules/userListing.js"
import { rateLimit } from "../src/rules/rateLimit.js"
import { businessFlow } from "../src/rules/businessFlow.js"
import { ssrf } from "../src/rules/ssrf.js"
import { massAssignment } from "../src/rules/massAssignment.js"
import { consumption } from "../src/rules/consumption.js"

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "fixtures/express-extra")
const routes = mapRoutes(root)
const byRoute = new Map(routes.map(r => [`${r.method} ${r.path}`, r]))
const findings = [...routes.flatMap(r => [bola, bfla, userListing].map(rule => rule(r)).filter(Boolean)), ...misconfig(root)]
const find = (rule, route) => findings.find(f => f.rule === rule && f.route === route)
const decorated = mapRoutes(path.join(path.dirname(fileURLToPath(import.meta.url)), "fixtures/decorators"))
const get = key => decorated.find(r => `${r.method} ${r.path}` === key)
const found = (rule, route) => decorated.map(r => [bola, bfla].map(f => f(r))).flat().find(f => f?.rule === rule && f.route === route)

test("HTTP client calls are not routes, a route in a return statement is", () => {
	assert.ok(![...byRoute.keys()].some(k => k.includes("/admin/dashboard") || k.includes("/admin/auth-provider")), "client.get(url, config) in a frontend service")
	assert.ok(![...byRoute.keys()].some(k => k.includes("/onboarding/")), "{ addConfig: config => restApi.post(url, config) }")
	assert.ok(byRoute.has("GET /university/*"), "return webRouter.get(path, handler)")
})

test("an auth middleware factory with a scope counts as a role check", () => {
	const route = byRoute.get("POST /internal/credentials/resolve")
	assert.equal(route.auth, true)
	assert.equal(route.role, true)
	assert.equal(find("BFLA", "POST /internal/credentials/resolve"), undefined)
})

test("public handshakes, metrics, HEAD reads and random UUIDs", () => {
	assert.equal(find("BFLA", "GET /system/ping"), undefined)
	assert.equal(find("BFLA", "GET /metrics").severity, "MEDIUM")
	assert.equal(find("BOLA", "HEAD /items/:id"), undefined, "HEAD is a read, like GET")
	assert.equal(find("BOLA", "DELETE /api/uploads/:uuid").severity, "MEDIUM")
})

test("CORS used only in development, and * with credentials, are LOW", () => {
	const cors = findings.filter(f => f.rule === "CORS")
	assert.equal(cors.length, 2)
	assert.ok(cors.every(f => f.severity === "LOW"))
	assert.ok(cors.some(f => /development/.test(f.message)))
	assert.ok(cors.some(f => /browsers refuse/.test(f.message)))
})

test("decorator controllers: n8n's @RestController and NestJS @Controller", () => {
	assert.equal(get("GET /rest/tags").role, true, "@GlobalScope under /rest")
	assert.equal(get("POST /rest/tags/login").auth, false, "skipAuth")
	assert.ok(get("POST /rest/tags/login").middleware.includes("rateLimit"))
	assert.equal(get("DELETE /scim/v2/Users/:id").role, true, "route options imported from another file")
	assert.equal(found("BOLA", "DELETE /rest/tags/:tagId").severity, "HIGH", "@Param is the id")
	assert.equal(found("BOLA", "DELETE /rest/tags/own/:tagId"), undefined)
	assert.equal(get("GET /api/notes/:id").auth, true, "setGlobalPrefix and @UseGuards")
	assert.equal(found("BOLA", "GET /api/notes/:id"), undefined, "@CurrentUser() is the caller")
	assert.ok(found("BOLA", "DELETE /api/notes/:id"))
	assert.equal(get("GET /api/status/health").auth, false, "@Public() skips the APP_GUARD")
	assert.equal(get("GET /api/status/me").auth, true, "APP_GUARD covers the rest")
})

test("handlers behind wrapController(raw), super-admin checks and a request context", () => {
	assert.equal(find("BFLA", "GET /admin/members"), undefined, "hasSuperAdminPermission(req.superAdmin) in the wrapped handler")
	assert.equal(find("BOLA", "DELETE /dashboards/:id"), undefined, "getContextFromReq(req).models.dashboards.deleteById(id)")
	assert.equal(find("BOLA", "DELETE /reports/:id").severity, "HIGH", "an unscoped query in the same wrapped controller")
})

test("operator words on a record, behind a login or on a public read are not HIGH", () => {
	assert.equal(find("BFLA", "GET /feature/:id/log").severity, "LOW", "the log of one record")
	assert.equal(find("BFLA", "POST /projects/:id/config").severity, "LOW")
	assert.equal(find("BFLA", "GET /public/config").severity, "LOW", "settings a client reads before signing in")
	assert.equal(find("BFLA", "POST /admin/maintenance/login"), undefined, "signing in to the operator area")
	assert.equal(find("BFLA", "GET /system/liveness"), undefined, "a liveness probe")
})

test("decorator options name a right, open a route, or are switched off", () => {
	assert.equal(get("GET /api/admin/config").role, true, "@Authenticated({ admin: true })")
	assert.equal(get("GET /api/admin/config/public").auth, false, "@Authenticated({ public: true })")
	assert.equal(found("BFLA", "POST /api/admin/config/reset").severity, "HIGH", "admin: false is no role check")
	assert.equal(found("BFLA", "POST /api/internal/:baseId"), undefined, "this.checkAcl(req)")
})

test("an open route that lists every user", () => {
	assert.equal(find("DATA_EXPOSURE", "GET /allusers").severity, "MEDIUM")
	assert.equal(find("DATA_EXPOSURE", "GET /me/users"), undefined, "behind a login")
})

test("a frontend client wrapper, a record opened by a secret token, and a share link", () => {
	assert.ok(!byRoute.has("POST /loginmethod/test"), "const testLoginMethod = body => client.post(url, body)")
	assert.equal(find("BOLA", "POST /mcp/:flowId"), undefined, "timingSafeEqual on the record's token")
	assert.equal(find("BOLA", "POST /shares/:share_id/files"), undefined, "a share link is opened by whoever holds it")
})

test("a global login with an allow-list, and a query scoped to the caller's workspace", () => {
	const allowlist = mapRoutes(path.join(path.dirname(fileURLToPath(import.meta.url)), "fixtures/express-allowlist"))
	const at = key => allowlist.find(r => `${r.method} ${r.path}` === key)
	assert.equal(at("GET /api/v1/ping").auth, false, "listed in WHITELIST_URLS")
	assert.equal(at("POST /api/v1/credentials/authorize/:credentialId").auth, true, "verifyToken for everything else")
	assert.equal(bola(at("POST /api/v1/credentials/refresh/:credentialId")).owasp, "API1/API2: no auth at all")
	assert.equal(bola(at("POST /api/v1/credentials/authorize/:credentialId")), null, "getActiveWorkspaceIdForRequest(req) in the query")
})

test("middleware judged by its body: refusals, roles, optional logins and status comparisons", () => {
	const dir = path.join(path.dirname(fileURLToPath(import.meta.url)), "fixtures/behaviour")
	const at = key => mapRoutes(dir).find(r => `${r.method} ${r.path}` === key)
	assert.equal(at("GET /me").auth, true, "rejectWhenAnonymous refuses through deny(res) with 401")
	assert.equal(at("DELETE /staff/posts/:id").role, true, "mustBeStaff(area) sends 403 on a role test")
	assert.equal(at("GET /me").role, false)
	assert.equal(at("GET /feed").auth, false, "an optional login refuses nobody")
	assert.equal(at("GET /challenge").auth, false, "res.statusCode > 401 compares a status, it does not send one")
	assert.equal(at("GET /inline").auth, true, "an inline middleware that sends 401")
	assert.deepEqual([...at("GET /me").checks], [["rejectWhenAnonymous", "auth"]])
})

test("the caller is whatever the route's login put on the request", () => {
	const dir = path.join(path.dirname(fileURLToPath(import.meta.url)), "fixtures/behaviour")
	const routes = mapRoutes(dir)
	const at = key => routes.find(r => `${r.method} ${r.path}` === key)
	assert.deepEqual([...at("GET /posts/:id").callerFields], ["account"], "loadAccount sets req.account")
	assert.equal(bola(at("GET /posts/:id")), null, "findOne({ author: req.account.id })")
	assert.equal(bola(at("GET /drafts/:id")), null, "const { account } = req")
	assert.ok(bola(at("GET /loose/:id")), "findById(id) ignores req.account")
})

test("a check judged once stands for the same name where its body is out of reach", () => {
	const dir = path.join(path.dirname(fileURLToPath(import.meta.url)), "fixtures/behaviour")
	const route = mapRoutes(dir).find(r => r.path === "/shared")
	assert.equal(route.auth, true, "shared.rejectWhenAnonymous from a package borrows rejectWhenAnonymous's verdict")
})

test("koa: router.routes() mounts, router.del, an optional koa-jwt and ctx.state.user", () => {
	const dir = path.join(path.dirname(fileURLToPath(import.meta.url)), "fixtures/koa")
	const routes = mapRoutes(dir)
	const at = key => routes.find(r => `${r.method} ${r.path}` === key)
	assert.ok(at("DELETE /api/notes/:id"), "router.del under /api, through api.use(notes) and root.use(\"/api\", api.routes())")
	assert.equal(at("GET /api/public").auth, false, "koaJwt({ passthrough: true }) lets anyone through")
	assert.equal(at("GET /api/notes/:id").auth, true)
	assert.equal(bola(at("GET /api/notes/:id")), null, "findOne({ owner: ctx.state.user.id })")
	assert.ok(bola(at("DELETE /api/notes/:id")))
})

test("fastify: route(), hooks in route options and on the plugin, and an options prefix", () => {
	const dir = path.join(path.dirname(fileURLToPath(import.meta.url)), "fixtures/fastify")
	const routes = mapRoutes(dir)
	const at = key => routes.find(r => `${r.method} ${r.path}` === key)
	assert.equal(at("GET /notes/:id").auth, true, "onRequest: [server.authenticate], url: options.prefix + \"notes/:id\"")
	assert.equal(at("DELETE /notes/:id").auth, true, "preHandler: server.authenticate, method: [\"DELETE\"]")
	assert.equal(at("GET /drafts/:id").auth, true, "server.get(path, { preValidation }, handler)")
	assert.equal(at("GET /open").auth, false)
	assert.equal(at("GET /admin/stats").auth, true, "addHook(\"onRequest\", server.authenticate) on the plugin")
	assert.equal(bola(at("GET /notes/:id")), null)
	assert.ok(bola(at("DELETE /notes/:id")))
	assert.ok(bola(at("GET /drafts/:id")))
})

test("a controller's @Middleware() check runs before its routes", () => {
	assert.equal(found("BOLA", "GET /rest/workflow-stats/:id/counts"), undefined, "hasWorkflowAccess loads the workflow for req.user first")
})

test("words that only look risky: sort order, LFS verify, passkeys, public reads, config reads", () => {
	const dir = path.join(path.dirname(fileURLToPath(import.meta.url)), "fixtures/fastify")
	const routes = mapRoutes(dir)
	const at = key => routes.find(r => `${r.method} ${r.path}` === key)
	assert.equal(at("GET /system/settings").role, true, "config: { permissions: [\"manage:system\"] }")
	assert.equal(businessFlow(at("POST /views/:id/order")), null, "the order of views in a list")
	assert.ok(businessFlow(at("POST /shop/orders")), "an order in a shop")
	assert.equal(rateLimit(at("POST /repo/info/lfs/objects/basic/verify")), null, "verifies an object, takes no code")
	assert.equal(rateLimit(at("POST /passkey/login")), null, "a signed challenge, nothing to guess")
	assert.ok(rateLimit(at("POST /auth/verify")), "a code check")
	assert.equal(bola(at("GET /public/files/:id")), null, "public by its path")
	assert.equal(bfla(at("GET /api/config")).severity, "LOW", "settings a client reads")
})

test("a right checked in the service, and calls that only look like routes", () => {
	assert.equal(find("BFLA", "POST /metric-definitions"), undefined, "insertMetric checks canCreateMetric before Item.create")
	assert.ok(find("BFLA", "POST /catalogue"), "nothing checks the right")
	assert.ok(!byRoute.has("GET /application"), "$registry.get(\"application\", name)")
	assert.ok(!byRoute.has("POST /two-factor-auth/verify"), "client.post(url, body, { headers })")
})

test("a decorator that sets metadata for a guard, and a route open only during setup", () => {
	assert.equal(get("DELETE /api/admin/backups").role, true, "@MaintenanceRoute() feeds MaintenanceAuthGuard")
	assert.equal(found("BFLA", "POST /api/admin/backups/start-restore")?.severity, "LOW", "setup: true closes once an admin exists")
})

test("error leaks, verification links, demo resets and encoded query values", () => {
	const leaks = misconfig(root).filter(f => f.rule === "ERROR_LEAK" && f.severity === "MEDIUM")
	assert.equal(leaks.length, 1, "res.status(500).send(err.stack) only; not Resource.stack(), not process.send")
	assert.equal(rateLimit(byRoute.get("POST /users/email/verify")), null, "a link token, not a code")
	assert.equal(rateLimit(byRoute.get("POST /demo-datasource/reset")), null, "resets demo data, not a password")
	assert.ok(rateLimit(byRoute.get("POST /auth/reset/:token")), "a password reset")
	assert.equal(ssrf(byRoute.get("GET /giphy")), null, "encodeURIComponent into a fixed host's query")
	assert.ok(ssrf(byRoute.get("GET /proxy")), "the client picks the path")
})

test("public profiles, catalogues, file names, version pages, in-memory maps, public forms and validated bodies", () => {
	assert.equal(bola(byRoute.get("GET /profiles/:username")), null, "a public profile page")
	assert.equal(bola(byRoute.get("GET /node-types/:name")), null, "a catalogue the app ships")
	assert.equal(bola(byRoute.get("GET /editorconfig/:filename")), null, "a file name, not a record id")
	assert.equal(bfla(byRoute.get("GET /rest/admin/application-version")).severity, "LOW", "what the client shows")
	assert.equal(bfla(byRoute.get("POST /poll-auth")), null, "pendingAuths is a Map")
	assert.equal(bfla(byRoute.get("POST /api/public/abuse-reports")), null, "a public form")
	assert.equal(massAssignment(byRoute.get("POST /qa-overrides")), null, "validate(schema) before the handler")
	assert.ok(!consumption(root).some(f => f.where.startsWith("scripts/")), "scripts/ do not serve users")
})
