const express = require("express")
const app = express()
app.get("/debug/dump", (req, res) => res.json(process.env))
