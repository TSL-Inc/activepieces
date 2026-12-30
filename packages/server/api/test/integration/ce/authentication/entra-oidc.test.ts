import fs from 'node:fs'
import path from 'node:path'
import { isEntraDomainAllowed, loadEntraOidcConfig } from '../../../../src/app/authentication/entra-oidc/entra-oidc.config'

const ENTRA_ENV_KEYS = [
    'AP_ENTRA_ENABLED',
    'AP_ENTRA_TENANT_ID',
    'AP_ENTRA_CLIENT_ID',
    'AP_ENTRA_CLIENT_SECRET',
    'AP_ENTRA_ALLOWED_DOMAINS',
    'AP_PASSWORD_AUTH_DISABLED',
] as const

const TEST_TENANT_ID = '11111111-2222-4333-8444-555555555555'

function clearEntraEnv(): void {
    for (const key of ENTRA_ENV_KEYS) {
        delete process.env[key]
    }
}

describe('Entra OIDC Config & License Boundary', () => {
    const savedEnv: Record<string, string | undefined> = {}

    beforeEach(() => {
        for (const key of ENTRA_ENV_KEYS) {
            savedEnv[key] = process.env[key]
        }
        clearEntraEnv()
    })

    afterEach(() => {
        clearEntraEnv()
        for (const key of ENTRA_ENV_KEYS) {
            const val = savedEnv[key]
            if (val !== undefined) {
                process.env[key] = val
            }
        }
    })

    it('returns null when AP_ENTRA_ENABLED is unset or false', () => {
        expect(loadEntraOidcConfig()).toBeNull()

        process.env.AP_ENTRA_ENABLED = 'false'
        expect(loadEntraOidcConfig()).toBeNull()
    })

    it('throws when AP_ENTRA_ENABLED=true and tenantId is common/organizations/consumers or non-UUID', () => {
        process.env.AP_ENTRA_ENABLED = 'true'
        process.env.AP_ENTRA_CLIENT_ID = 'client-123'
        process.env.AP_ENTRA_CLIENT_SECRET = 'secret-456'

        for (const badTenant of ['common', 'organizations', 'consumers', 'contoso.onmicrosoft.com', '']) {
            process.env.AP_ENTRA_TENANT_ID = badTenant
            expect(() => loadEntraOidcConfig()).toThrow()
        }
    })

    it('throws when AP_ENTRA_ENABLED=true and clientId or clientSecret is missing', () => {
        process.env.AP_ENTRA_ENABLED = 'true'
        process.env.AP_ENTRA_TENANT_ID = TEST_TENANT_ID
        expect(() => loadEntraOidcConfig()).toThrow()

        process.env.AP_ENTRA_CLIENT_ID = 'client-123'
        expect(() => loadEntraOidcConfig()).toThrow()

        delete process.env.AP_ENTRA_CLIENT_ID
        process.env.AP_ENTRA_CLIENT_SECRET = 'secret-456'
        expect(() => loadEntraOidcConfig()).toThrow()
    })

    it('normalizes allowedDomains (lowercased, trimmed) and defaults to tridentspatial.com', () => {
        process.env.AP_ENTRA_ENABLED = 'true'
        process.env.AP_ENTRA_TENANT_ID = TEST_TENANT_ID
        process.env.AP_ENTRA_CLIENT_ID = 'client-123'
        process.env.AP_ENTRA_CLIENT_SECRET = 'secret-456'

        const defaultConfig = loadEntraOidcConfig()
        expect(defaultConfig).toEqual({
            tenantId: TEST_TENANT_ID,
            clientId: 'client-123',
            clientSecret: 'secret-456',
            allowedDomains: ['tridentspatial.com'],
        })

        process.env.AP_ENTRA_ALLOWED_DOMAINS = '  TridentSpatial.com ,  EXAMPLE.ORG , '
        const customConfig = loadEntraOidcConfig()
        expect(customConfig?.allowedDomains).toEqual(['tridentspatial.com', 'example.org'])
    })

    it('enforces exact domain matching and rejects lookalike suffixes or malformed emails', () => {
        const allowed = ['tridentspatial.com']
        expect(isEntraDomainAllowed('Alice@TridentSpatial.com', allowed)).toBe(true)
        expect(isEntraDomainAllowed('  bob@tridentspatial.com ', allowed)).toBe(true)
        expect(isEntraDomainAllowed('user@evil.com', allowed)).toBe(false)
        expect(isEntraDomainAllowed('user@tridentspatial.com.evil.com', allowed)).toBe(false)
        expect(isEntraDomainAllowed('user@sub.tridentspatial.com', allowed)).toBe(false)
        expect(isEntraDomainAllowed('no-at-sign', allowed)).toBe(false)
        expect(isEntraDomainAllowed('a@b@tridentspatial.com', allowed)).toBe(false)
        expect(isEntraDomainAllowed('user@tridentspatial.com', [])).toBe(false)
    })

    it('imports zero ee modules inside packages/server/api/src/app/authentication/entra-oidc', () => {
        const entraDir = path.resolve(__dirname, '../../../../src/app/authentication/entra-oidc')
        expect(fs.existsSync(entraDir)).toBe(true)
        const files = fs.readdirSync(entraDir).filter((f) => f.endsWith('.ts'))
        expect(files.length).toBeGreaterThan(0)
        for (const file of files) {
            const content = fs.readFileSync(path.join(entraDir, file), 'utf8')
            expect(content).not.toMatch(/(?:from|import)\s+['"][^'"]*\/ee(?:\/|['"])/)
            expect(content).not.toMatch(/packages\/ee/)
        }
    })
})
