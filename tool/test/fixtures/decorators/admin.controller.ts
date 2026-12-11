import { Controller, Get, Param, Post, Req } from "@nestjs/common"

@Controller("admin/config")
export class ConfigAdminController {
	@Get()
	@Authenticated({ permission: Permission.AdminConfigRead, admin: true })
	getConfig() {
		return this.service.getConfig()
	}

	@Get("public")
	@Authenticated({ public: true })
	getPublicConfig() {
		return this.service.getPublicConfig()
	}

	@Post("reset")
	@Authenticated({ admin: false })
	reset() {
		return this.service.reset()
	}
}

@Controller("internal")
export class InternalController {
	@Post(":baseId")
	async run(@Param("baseId") baseId: string, @Req() req: Request) {
		await this.checkAcl(req)
		return this.handlers.run(baseId)
	}
}
