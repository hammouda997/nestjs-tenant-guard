# nestjs-tenant-guard

NestJS decorators and guards for **multi-tenant organization isolation** and **RBAC** — extracted from [TenantForge](https://github.com/hammouda997/tenantforge).

## Install

```bash
npm install @hammouda997/nestjs-tenant-guard
```

## Usage

```typescript
import {
  ORG_HEADER,
  RequireRole,
  CurrentOrg,
  TenantGuard,
  RolesGuard,
} from '@hammouda997/nestjs-tenant-guard';

const ROLE_HIERARCHY = {
  VIEWER: 1,
  MEMBER: 2,
  ADMIN: 3,
  OWNER: 4,
};

@Controller('projects')
@UseGuards(JwtAuthGuard, TenantGuard, RolesGuard)
export class ProjectsController {
  @Get()
  @RequireRole('MEMBER', 'ADMIN', 'OWNER')
  list(@CurrentOrg() orgId: string) {
    return this.service.list(orgId);
  }
}
```

Provide `TenantGuard` with a membership lookup function wired to your Prisma/DB layer.

## API

| Export | Description |
|--------|-------------|
| `ORG_HEADER` | Header name: `x-organization-id` |
| `@RequireRole(...roles)` | Method/class decorator for RBAC |
| `@CurrentOrg()` | Param decorator for active org ID |
| `@CurrentMembership()` | Param decorator for membership |
| `TenantGuard` | Validates org membership |
| `RolesGuard` | Enforces role hierarchy |

## License

MIT
