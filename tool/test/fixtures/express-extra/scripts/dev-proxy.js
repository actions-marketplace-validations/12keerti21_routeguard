// a developer's proxy: third-party answers stored without checks, but nobody's data
const peers = new Set()
fetch("http://localhost:9000/peers").then(r => r.json()).then(list => list.forEach(p => peers.add(p)))
