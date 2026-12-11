import { Controller, Delete, Post } from "@nestjs/common"
import { MaintenanceRoute } from "./maintenance.guard"
import { Authenticated } from "./auth"

@Controller("admin/backups")
export class BackupsController {
	@Delete()
	@MaintenanceRoute()
	async remove() {
		return await this.backups.deleteAll()
	}

	@Post("start-restore")
	@Authenticated({ public: true, setup: true })
	async restore() {
		return await this.backups.restore()
	}
}
