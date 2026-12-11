import express from "express"
import { WHITELIST_URLS, API_KEY_BLACKLIST_URLS } from "./constants"
import Credential from "./credential"

const app = express()
const router = express.Router()
const whitelistURLs = WHITELIST_URLS.filter(url => !url.includes("debug"))

app.use(async (req, res, next) => {
	const isWhitelisted = whitelistURLs.some(url => req.path.startsWith(url))
	if (isWhitelisted) {
		next()
	} else {
		if (API_KEY_BLACKLIST_URLS.some(url => req.path.startsWith(url))) return res.sendStatus(401)
		verifyToken(req, res, next)
	}
})

router.get("/ping", (req, res) => res.send("pong"))
router.post("/credentials/refresh/:credentialId", async (req, res) => res.json(await Credential.findOneBy({ id: req.params.credentialId })))
router.post("/credentials/authorize/:credentialId", async (req, res) => {
	const workspaceId = getActiveWorkspaceIdForRequest(req)
	res.json(await Credential.findOneBy({ id: req.params.credentialId, workspaceId }))
})
app.use("/api/v1", router)
