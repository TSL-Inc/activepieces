import { ActivepiecesError, ErrorCode, isNil } from '@activepieces/core-utils'
import { system } from '../../helper/system/system'
import { AppSystemProp } from '../../helper/system/system-props'

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const DEFAULT_ALLOWED_DOMAINS = ['tridentspatial.com'] as const

export type EntraOidcConfig = {
    tenantId: string
    clientId: string
    clientSecret: string
    allowedDomains: string[]
}

export function loadEntraOidcConfig(): EntraOidcConfig | null {
    if (system.getBoolean(AppSystemProp.ENTRA_ENABLED) !== true) {
        return null
    }

    const tenantId = system.get(AppSystemProp.ENTRA_TENANT_ID)?.trim() ?? ''
    if (!UUID_REGEX.test(tenantId)) {
        throw new ActivepiecesError(
            {
                code: ErrorCode.SYSTEM_PROP_INVALID,
                params: { prop: AppSystemProp.ENTRA_TENANT_ID },
            },
            'AP_ENTRA_TENANT_ID must be a single-tenant UUID (common/organizations/consumers are disallowed)',
        )
    }

    const clientId = system.get(AppSystemProp.ENTRA_CLIENT_ID)?.trim() ?? ''
    if (clientId.length === 0) {
        throw new ActivepiecesError(
            {
                code: ErrorCode.SYSTEM_PROP_NOT_DEFINED,
                params: { prop: AppSystemProp.ENTRA_CLIENT_ID },
            },
            'AP_ENTRA_CLIENT_ID must be set when AP_ENTRA_ENABLED=true',
        )
    }

    const clientSecret = system.get(AppSystemProp.ENTRA_CLIENT_SECRET)?.trim() ?? ''
    if (clientSecret.length === 0) {
        throw new ActivepiecesError(
            {
                code: ErrorCode.SYSTEM_PROP_NOT_DEFINED,
                params: { prop: AppSystemProp.ENTRA_CLIENT_SECRET },
            },
            'AP_ENTRA_CLIENT_SECRET must be set when AP_ENTRA_ENABLED=true',
        )
    }

    const rawDomains = system.get(AppSystemProp.ENTRA_ALLOWED_DOMAINS)
    const normalizedDomains = isNil(rawDomains)
        ? []
        : rawDomains
            .split(',')
            .map((domain) => domain.trim().toLowerCase())
            .filter((domain) => domain.length > 0)

    return {
        tenantId,
        clientId,
        clientSecret,
        allowedDomains: normalizedDomains.length > 0 ? normalizedDomains : [...DEFAULT_ALLOWED_DOMAINS],
    }
}

export function isEntraDomainAllowed(email: string, allowedDomains: readonly string[]): boolean {
    if (allowedDomains.length === 0) {
        return false
    }
    const normalizedEmail = email.trim().toLowerCase()
    const parts = normalizedEmail.split('@')
    if (parts.length !== 2) {
        return false
    }
    const [localPart, domain] = parts
    if (localPart.length === 0 || domain.length === 0) {
        return false
    }
    return allowedDomains.some((allowed) => allowed.trim().toLowerCase() === domain)
}

export function assertPasswordAuthEnabled(): void {
    if (system.getBoolean(AppSystemProp.PASSWORD_AUTH_DISABLED) === true) {
        throw new ActivepiecesError({
            code: ErrorCode.PASSWORD_AUTH_DISABLED,
            params: {},
        })
    }
}

