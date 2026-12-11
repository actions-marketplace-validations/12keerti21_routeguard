module.exports = async (ctx, next) => {
	ctx.assert(ctx.state.user, 401)
	await next()
}
