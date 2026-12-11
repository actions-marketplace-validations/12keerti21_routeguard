import { applyDecorators, CanActivate, Injectable, SetMetadata } from "@nestjs/common"

// sets metadata the guard below reads
export const MaintenanceRoute = (options = {}) => applyDecorators(SetMetadata("auth_route", options))

@Injectable()
export class MaintenanceAuthGuard implements CanActivate {
	canActivate(context) {
		return Boolean(this.reflector.get("auth_route", context.getHandler()))
	}
}
