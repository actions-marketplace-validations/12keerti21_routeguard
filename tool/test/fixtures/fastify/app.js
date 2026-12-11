const fastify = require("fastify")()
const Note = require("./note")

fastify.decorate("authenticate", async (req, reply) => {
	await req.jwtVerify()
})

async function notes(server, options) {
	server.route({
		method: "GET",
		url: options.prefix + "notes/:id",
		onRequest: [server.authenticate],
		handler: async req => Note.findOne({ id: req.params.id, owner: req.user.id })
	})
	server.route({
		method: ["DELETE"],
		url: "/notes/:id",
		preHandler: server.authenticate,
		handler: async req => Note.findByIdAndDelete(req.params.id)
	})
	server.get("/drafts/:id", { preValidation: [server.authenticate] }, async req => Note.findById(req.params.id))
	server.get("/open", async () => [])
}

async function admin(server) {
	server.addHook("onRequest", server.authenticate)
	server.get("/admin/stats", async () => ({}))
}

fastify.register(notes)
fastify.register(admin)
fastify.listen({ port: 3000 })

async function misc(server) {
	server.get("/system/settings", { config: { permissions: ["manage:system"] } }, async () => ({}))
	server.post("/views/:id/order", { onRequest: [server.authenticate] }, async () => ({}))
	server.post("/shop/orders", { onRequest: [server.authenticate] }, async req => Note.create(req.body))
	server.post("/repo/info/lfs/objects/basic/verify", async () => ({}))
	server.post("/passkey/login", async () => ({}))
	server.post("/auth/verify", async () => ({}))
	server.get("/public/files/:id", { onRequest: [server.authenticate] }, async req => Note.findById(req.params.id))
	server.get("/api/config", async () => ({}))
}
fastify.register(misc)
