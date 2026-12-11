import express from "express"
import { rejectWhenAnonymous, mustBeStaff, loadMember, errorChallenge, loadAccount } from "./guards"
import Post from "./post"
import * as shared from "@acme/guards"

const app = express()
app.get("/me", rejectWhenAnonymous, (req, res) => res.json(req.member))
app.delete("/staff/posts/:id", rejectWhenAnonymous, mustBeStaff("posts"), (req, res) => res.sendStatus(204))
app.get("/feed", loadMember, (req, res) => res.json([]))
app.get("/challenge", errorChallenge, (req, res) => res.json({}))
app.get(
	"/inline",
	(req, res, next) => (req.session?.member ? next() : res.status(401).end()),
	(req, res) => res.json({})
)
app.get("/posts/:id", loadAccount, async (req, res) => res.json(await Post.findOne({ _id: req.params.id, author: req.account.id })))
app.get("/drafts/:id", loadAccount, async (req, res) => {
	const { account } = req
	res.json(await Post.findOne({ _id: req.params.id, author: account.id }))
})
app.get("/loose/:id", loadAccount, async (req, res) => res.json(await Post.findById(req.params.id)))
// the package is not here to read; the same name was judged above
app.get("/shared", shared.rejectWhenAnonymous, (req, res) => res.json({}))
