// What a middleware does, whatever it is called: refuses the request (401/403), reads a credential,
// reads a role, or puts the caller on the request
import { walk, isCallNode, isMemberNode } from "./mapper.js"

const REJECT_CLASS = /Unauthori[sz]ed|Unauthenticated|Forbidden|Authenticat\w*Error|AuthError|PermissionDenied|AccessDenied|NotAllowed|InsufficientPermission/
const REJECT_NAME = /^(UNAUTHORI[SZ]ED|FORBIDDEN|HTTP_401\w*|HTTP_403\w*)$/
const CREDENTIAL = /^(authorization|cookies?|session|token|access_?token|bearer|api_?key|x-api-key|jwt|isAuthenticated|signedCookies)$/i
const CREDENTIAL_CALL = /^(verify|jwtVerify|decode|verifyToken|verifyIdToken|authenticate|getSession|getServerSession|getToken|validateApiKey|validateAPIKey)$/
const ROLE_FIELD = /^(roles?|permissions?|perms|isAdmin|is_?admin|admin|scopes?|groups?|privileges?|capabilit(y|ies)|access_?level|is_?staff|is_?superuser|rights?|acl)$/i
const CALLER_FIELD = /^(user|auth|account|principal|identity|currentUser|session)$/
const CALLER_NAME = /user|account|member|principal|identity|actor|caller|viewer|customer|subject|claims|session|^auth/i
const TOKEN_VALUE = /^(decoded|claims|payload|tokenPayload|jwtPayload|verified|decodedToken)$/
const fromToken = node => {
	let found = false
	walk(node, n => {
		if ((n.type === "Identifier" && TOKEN_VALUE.test(n.name)) || (isCallNode(n) && /^(verify|jwtVerify|verifyToken|verifyIdToken|decode)$/.test(propName(n.callee.property) ?? n.callee.name ?? ""))) found = true
	})
	return found
}
// parts of the request itself, not something a login put there
const REQUEST_PART = /^(body|params|query|headers|url|method|path|originalUrl|baseUrl|file|files|cookies|startTime|id|requestId|log|logger|locale|lang|t|i18n)$/
const MAX_DEPTH = 2

const propName = n => (n?.type === "Identifier" ? n.name : n?.type === "StringLiteral" ? n.value : null)

// 401, 403, StatusCodes.UNAUTHORIZED
function statusCode(n) {
	if (n?.type === "NumericLiteral" && (n.value === 401 || n.value === 403)) return n.value
	if (isMemberNode(n) && REJECT_NAME.test(propName(n.property) ?? "")) return /403|FORBIDDEN/.test(propName(n.property)) ? 403 : 401
	return 0
}

// a code sent or thrown, not compared: res.status(401), { status: 403 }, res.statusCode = 401, new ForbiddenError()
function rejects(n) {
	if (isCallNode(n) || n.type === "NewExpression") {
		const code = n.arguments.map(statusCode).find(Boolean)
		if (code) return code
	}
	if (n.type === "ObjectProperty" && /^(status|statusCode|code)$/.test(propName(n.key) ?? "")) return statusCode(n.value)
	if (n.type === "AssignmentExpression" && /^(status|statusCode)$/.test(propName(n.left.property) ?? "")) return statusCode(n.right)
	if (n.type === "NewExpression" && REJECT_CLASS.test(n.callee.name ?? propName(n.callee.property) ?? "")) return /Forbidden|Permission|AccessDenied|NotAllowed/.test(n.callee.name ?? propName(n.callee.property)) ? 403 : 401
	return 0
}

export function judgeBody(fn, file, resolve, depth = 0, seen = new Set()) {
	// fields: what it puts on the request (req.member = …, res.locals.account = …), which handlers read as the caller
	const out = { reject401: false, reject403: false, credential: false, role: false, setsCaller: false, fields: new Set() }
	if (!fn?.body || seen.has(fn)) return out
	seen.add(fn)
	walk(fn.body, n => {
		const code = rejects(n)
		if (code === 401) out.reject401 = true
		if (code === 403) out.reject403 = true
		if (isMemberNode(n)) {
			const name = propName(n.property)
			if (name && CREDENTIAL.test(name)) out.credential = true
		}
		// if (!user.roles.includes("admin")): a role decides; req.user = { id, role } only carries it
		if (n.type === "IfStatement" || n.type === "ConditionalExpression")
			walk(n.test, t => {
				if ((isMemberNode(t) && ROLE_FIELD.test(propName(t.property) ?? "")) || (t.type === "Identifier" && ROLE_FIELD.test(t.name))) out.role = true
			})
		// req.user = decoded, res.locals.user = …
		if (n.type === "AssignmentExpression" && isMemberNode(n.left)) {
			const name = propName(n.left.property)
			if (CALLER_FIELD.test(name ?? "")) out.setsCaller = true
			const on = n.left.object
			const onRequest = (on.type === "Identifier" && /^(req|request)$/.test(on.name)) || (isMemberNode(on) && ["locals", "state"].includes(propName(on.property)))
			// req.member = …, or anything = decoded token; req.entity = await getEntity(id) is the record, not the caller
			if (name && onRequest && !REQUEST_PART.test(name) && (CALLER_NAME.test(name) || fromToken(n.right))) out.fields.add(name)
		}
		if (!isCallNode(n)) return
		const callee = isMemberNode(n.callee) ? propName(n.callee.property) : n.callee.name
		if (callee && CREDENTIAL_CALL.test(callee)) out.credential = true
		// req.header("authorization"), req.get("x-api-key")
		if (["header", "get"].includes(callee) && n.arguments[0]?.type === "StringLiteral" && CREDENTIAL.test(n.arguments[0].value)) out.credential = true
		// a helper of this project: what it does counts too
		if (depth < MAX_DEPTH && resolve) {
			const target = resolve(file, n.callee)
			if (target?.fn) {
				const inner = judgeBody(target.fn, target.file, resolve, depth + 1, seen)
				for (const k of Object.keys(out)) if (k !== "fields") out[k] ||= inner[k]
				inner.fields.forEach(f => out.fields.add(f))
			}
		}
	})
	return out
}

// "auth", "role" or null
export function verdictOf(signals) {
	if (signals.reject403 && signals.role) return "role"
	// an optional login sets the caller when a token is there but never refuses: not a check
	if (signals.reject401 || (signals.reject403 && signals.credential)) return "auth"
	return null
}
