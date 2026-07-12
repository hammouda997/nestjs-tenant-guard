import {
  CanActivate,
  ExecutionContext,
  ForbiddenException,
  Injectable,
  SetMetadata,
  UnauthorizedException,
  createParamDecorator,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';

export const ORG_HEADER = 'x-organization-id';
export const ROLES_KEY = 'roles';

export type TenantRole = string;

export interface TenantMembership {
  role: TenantRole;
  organizationId: string;
}

export interface TenantRequest {
  user?: { id: string };
  organizationId?: string;
  membership?: TenantMembership;
  headers: Record<string, string | string[] | undefined>;
}

export interface MembershipLookupResult {
  role: TenantRole;
  organizationId: string;
}

export type MembershipLookup = (
  userId: string,
  organizationId: string,
) => Promise<MembershipLookupResult | null>;

export const RequireRole = (...roles: TenantRole[]) => SetMetadata(ROLES_KEY, roles);

export const CurrentOrg = createParamDecorator((_data: unknown, ctx: ExecutionContext) => {
  const request = ctx.switchToHttp().getRequest<TenantRequest>();
  return request.organizationId;
});

export const CurrentMembership = createParamDecorator((_data: unknown, ctx: ExecutionContext) => {
  const request = ctx.switchToHttp().getRequest<TenantRequest>();
  return request.membership;
});

@Injectable()
export class TenantGuard implements CanActivate {
  constructor(
    private readonly lookupMembership: MembershipLookup,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<TenantRequest>();

    if (!request.user?.id) {
      throw new UnauthorizedException('Authentication required');
    }

    const orgId = request.headers[ORG_HEADER] as string | undefined;
    if (!orgId) {
      throw new ForbiddenException('Organization header required');
    }

    const membership = await this.lookupMembership(request.user.id, orgId);
    if (!membership) {
      throw new ForbiddenException('Not a member of this organization');
    }

    request.organizationId = orgId;
    request.membership = membership;
    return true;
  }
}

@Injectable()
export class RolesGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    private readonly roleHierarchy: Record<string, number>,
  ) {}

  canActivate(context: ExecutionContext): boolean {
    const requiredRoles = this.reflector.getAllAndOverride<TenantRole[]>(ROLES_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);

    if (!requiredRoles?.length) {
      return true;
    }

    const request = context.switchToHttp().getRequest<TenantRequest>();
    const membership = request.membership;

    if (!membership) {
      throw new ForbiddenException('Organization context required');
    }

    const userLevel = this.roleHierarchy[membership.role] ?? 0;
    const requiredLevel = Math.min(
      ...requiredRoles.map((role) => this.roleHierarchy[role] ?? Number.MAX_SAFE_INTEGER),
    );

    if (userLevel < requiredLevel) {
      throw new ForbiddenException('Insufficient permissions');
    }

    return true;
  }
}

export function createTenantGuards(
  lookupMembership: MembershipLookup,
  roleHierarchy: Record<string, number>,
): {
  tenantGuard: TenantGuard;
  rolesGuard: RolesGuard;
} {
  const tenantGuard = new TenantGuard(lookupMembership);
  const rolesGuard = new RolesGuard(new Reflector(), roleHierarchy);
  return { tenantGuard, rolesGuard };
}
