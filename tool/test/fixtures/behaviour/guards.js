// names that say nothing; the bodies say what they are
function deny(res) {
	return res.status(401).json({ error: "sign in" })
}

export function rejectWhenAnonymous(req, res, next) {
	if (!req.member) return deny(res)
	next()
}

export const mustBeStaff = area => (req, res, next) => {
	if (!req.member.roles.includes(area)) return res.sendStatus(403)
	next()
}

// sets the caller when a token is there, refuses nobody
export function loadMember(req, res, next) {
	const token = req.headers.authorization
	if (token) req.user = { id: token }
	next()
}

// compares a status, sends none
export function errorChallenge(err, req, res, next) {
	if (res.statusCode > 401) console.log("solved")
	next(err)
}

// puts the caller on the request under a name of this project's own
export async function loadAccount(req, res, next) {
	const token = req.get("authorization")
	if (!token) return res.status(401).end()
	req.account = await Accounts.fromToken(token)
	next()
}
