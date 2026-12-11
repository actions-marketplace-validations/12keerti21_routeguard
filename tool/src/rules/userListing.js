import { readFileSync } from "node:fs"
import path from "node:path"

// GetAllUsers(), list_users(), User.find({}): every account in one answer
const LIST_USERS = /\b(get_?all_?users|list_?(all_?)?users|find_?all_?users|fetch_?all_?users|all_?users)\s*\(/i

// the handler's source, whichever language it was read from
function handlerText(route) {
	if (route.go?.fn?.node) return route.go.fn.node.text
	if (route.py?.fn?.node) return route.py.fn.node.text
	if (route.fn) {
		try {
			return readFileSync(path.resolve(route.root ?? "", route.fnFile ?? route.file), "utf8").slice(route.fn.start, route.fn.end)
		} catch {
			return ""
		}
	}
	return ""
}

// API3: an open route answers with the whole user table, so anyone can enumerate the accounts
export function userListing(route) {
	// /scim/v2/Users: a provisioning API, reached with the identity provider's bearer token
	if (route.auth || route.method !== "GET" || /[:{]/.test(route.path) || /scim|\/v2\/Users$/i.test(route.path)) return null
	const text = handlerText(route)
	const match = text.match(LIST_USERS)
	if (!match) return null
	// ListUsers(ctx, &FindUser{Limit: &limitOne}): asks whether any user exists, returns none
	if (/limitOne|Limit:\s*&?1\b|\.Limit\(1\)|limit\s*=\s*1\b|\[:1\]/.test(text.slice(match.index, match.index + 200))) return null
	return {
		rule: "DATA_EXPOSURE",
		owasp: "API3:2023 Broken Object Property Level Authorization",
		severity: "MEDIUM",
		route: `${route.method} ${route.path}`,
		where: `${route.fnFile ?? route.file}:${route.line}`,
		message: `${match[1]}() answers an unauthenticated request, so anyone can list every account.`,
		fix: "Require sign-in (and usually an admin role) for user lists, or return only public profile fields."
	}
}
