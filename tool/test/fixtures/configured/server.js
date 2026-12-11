const express = require("express")
const Note = require("./note")

const app = express()

function gatekeeper(req, res, next) {
	next()
}
function hasCapability(right) {
	return (req, res, next) => next()
}

app.get("/notes/:id", gatekeeper, async (req, res) => res.json(await Note.findById(req.params.id)))
app.delete("/admin/notes/:id", gatekeeper, hasCapability("notes"), async (req, res) => res.json(await Note.findByIdAndDelete(req.params.id)))
app.put("/status/:id", async (req, res) => res.json(await Note.findByIdAndUpdate(req.params.id, req.body)))
app.put("/s/:slug", gatekeeper, async (req, res) => res.json(await Note.findOneAndUpdate({ slug: req.params.slug }, req.body)))
