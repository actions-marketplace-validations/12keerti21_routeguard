const Router = require("koa-router")
const auth = require("../auth")
const Note = require("../note")
const router = new Router()

router.get("/notes/:id", auth, async ctx => {
	ctx.body = await Note.findOne({ id: ctx.params.id, owner: ctx.state.user.id })
})
router.del("/notes/:id", auth, async ctx => {
	await Note.findByIdAndDelete(ctx.params.id)
	ctx.status = 204
})
router.get("/public", async ctx => {
	ctx.body = []
})

module.exports = router.routes()
