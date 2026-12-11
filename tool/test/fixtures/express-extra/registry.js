// lookups by key, not routes
export class Jobs {
	typeOf(name) {
		const type = this.$registry.get("application", name)
		return type
	}
}
// a frontend service: client.post(url, body, { headers }) is a request
export default client => ({
	verify(type, token) {
		return client.post("/two-factor-auth/verify/", { type }, { headers: { Authorization: `Bearer ${token}` } })
	}
})
