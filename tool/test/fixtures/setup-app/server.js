const express = require("express")
const app = express()
const router = express.Router()

router.post("/register", (req, res) => res.status(201).json({}))
router.post("/login", (req, res) => res.json({ data: { access_token: "t" } }))
// the handler reads the fields it needs
router.post("/notes", auth, async (req, res) => {
	const { title, body } = req.body
	res.status(201).json(await Note.create({ title, body }))
})
router.get("/notes/:noteId", auth, async (req, res) => res.json(await Note.findById(req.params.noteId)))
router.put("/users/:username/password", auth, (req, res) => res.sendStatus(204))
app.use("/api", router)
