const { hasSuperAdminPermission, getContextFromReq } = require("../access")
const Item = require("../item")

async function getMembers(req, res) {
	if (!hasSuperAdminPermission(req.superAdmin, "view")) return res.sendStatus(403)
	res.json([])
}

async function deleteDashboard(req, res) {
	const context = getContextFromReq(req)
	await context.models.dashboards.deleteById(req.params.id)
	res.sendStatus(204)
}

async function deleteReport(req, res) {
	await Item.deleteOne({ _id: req.params.id })
	res.sendStatus(204)
}

module.exports = { getMembers, deleteDashboard, deleteReport }
