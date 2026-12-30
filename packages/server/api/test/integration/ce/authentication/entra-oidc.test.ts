import { createHash, generateKeyPairSync } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { ApFlagId, ErrorCode, PlatformRole, UserIdentityProvider } from '@activepieces/shared'
import fastify, { FastifyInstance } from 'fastify'
import { serializerCompiler, validatorCompiler } from 'fastify-type-provider-zod'
import { StatusCodes } from 'http-status-codes'
import jwt from 'jsonwebtoken'
import { isEntraDomainAllowed, loadEntraOidcConfig } from '../../../../src/app/authentication/entra-oidc/entra-oidc.config'
import { passwordlessAuthController } from '../../../../src/app/authentication/passwordless-auth.controller'
import { userIdentityService } from '../../../../src/app/authentication/user-identity/user-identity-service'
import { databaseConnection } from '../../../../src/app/database/database-connection'
import { redisConnections } from '../../../../src/app/database/redis-connections'
import { errorHandler } from '../../../../src/app/helper/error-handler'
import { createMockSignInRequest, createMockSignUpRequest } from '../../../helpers/mocks/authn'
import { setupTestEnvironment, teardownTestEnvironment } from '../../../helpers/test-setup'

const ENTRA_ENV_KEYS = [
    'AP_ENTRA_ENABLED',
    'AP_ENTRA_TENANT_ID',
    'AP_ENTRA_CLIENT_ID',
    'AP_ENTRA_CLIENT_SECRET',
    'AP_ENTRA_ALLOWED_DOMAINS',
    'AP_PASSWORD_AUTH_DISABLED',
    'AP_FRONTEND_URL',
] as const

const TEST_TENANT_ID = '11111111-2222-4333-8444-555555555555'
const TEST_CLIENT_ID = 'test-entra-client-id'
const TEST_CLIENT_SECRET = 'test-entra-client-secret'

function clearEntraEnv(): void {
    for (const key of ENTRA_ENV_KEYS) {
        Reflect.deleteProperty(process.env, key)
    }
}

function makeRsaKeyPair(kid: string) {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
    const jwk = publicKey.export({ format: 'jwk' })
    return {
        kid,
        privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
        jwk: {
            ...jwk,
            kid,
            use: 'sig',
            alg: 'RS256',
        },
    }
}

function extractCookieValue(setCookieHeader: string | string[] | undefined, cookieName: string): string | null {
    const headers = Array.isArray(setCookieHeader) ? setCookieHeader : setCookieHeader ? [setCookieHeader] : []
    for (const header of headers) {
        const firstPart = header.split(';')[0] ?? ''
        const eqIdx = firstPart.indexOf('=')
        if (eqIdx > 0 && firstPart.slice(0, eqIdx).trim() === cookieName) {
            return decodeURIComponent(firstPart.slice(eqIdx + 1).trim())
        }
    }
    return null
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
        process.env.AP_ENTRA_CLIENT_ID = TEST_CLIENT_ID
        process.env.AP_ENTRA_CLIENT_SECRET = TEST_CLIENT_SECRET

        for (const badTenant of ['common', 'organizations', 'consumers', 'contoso.onmicrosoft.com', '']) {
            process.env.AP_ENTRA_TENANT_ID = badTenant
            expect(() => loadEntraOidcConfig()).toThrow()
        }
    })

    it('throws when AP_ENTRA_ENABLED=true and clientId or clientSecret is missing', () => {
        process.env.AP_ENTRA_ENABLED = 'true'
        process.env.AP_ENTRA_TENANT_ID = TEST_TENANT_ID
        expect(() => loadEntraOidcConfig()).toThrow()

        process.env.AP_ENTRA_CLIENT_ID = TEST_CLIENT_ID
        expect(() => loadEntraOidcConfig()).toThrow()

        delete process.env.AP_ENTRA_CLIENT_ID
        process.env.AP_ENTRA_CLIENT_SECRET = TEST_CLIENT_SECRET
        expect(() => loadEntraOidcConfig()).toThrow()
    })

    it('normalizes allowedDomains (lowercased, trimmed) and defaults to tridentspatial.com', () => {
        process.env.AP_ENTRA_ENABLED = 'true'
        process.env.AP_ENTRA_TENANT_ID = TEST_TENANT_ID
        process.env.AP_ENTRA_CLIENT_ID = TEST_CLIENT_ID
        process.env.AP_ENTRA_CLIENT_SECRET = TEST_CLIENT_SECRET

        const defaultConfig = loadEntraOidcConfig()
        expect(defaultConfig).toEqual({
            tenantId: TEST_TENANT_ID,
            clientId: TEST_CLIENT_ID,
            clientSecret: TEST_CLIENT_SECRET,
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

describe('Entra OIDC Integration & Password Auth Gate', () => {
    let app: FastifyInstance | null = null
    const originalFetch = globalThis.fetch
    const primaryKey = makeRsaKeyPair('kid-primary-1')
    const rotatedKey = makeRsaKeyPair('kid-rotated-2')

    beforeAll(async () => {
        app = await setupTestEnvironment()
    })

    afterAll(async () => {
        globalThis.fetch = originalFetch
        await teardownTestEnvironment()
    })

    beforeEach(async () => {
        globalThis.fetch = originalFetch
        process.env.AP_ENTRA_ENABLED = 'true'
        process.env.AP_ENTRA_TENANT_ID = TEST_TENANT_ID
        process.env.AP_ENTRA_CLIENT_ID = TEST_CLIENT_ID
        process.env.AP_ENTRA_CLIENT_SECRET = TEST_CLIENT_SECRET
        process.env.AP_ENTRA_ALLOWED_DOMAINS = 'tridentspatial.com'
        process.env.AP_PASSWORD_AUTH_DISABLED = 'false'
        process.env.AP_FRONTEND_URL = 'http://localhost:4200/'

        await databaseConnection().getRepository('flag').createQueryBuilder().delete().execute()
        await databaseConnection().getRepository('project').createQueryBuilder().delete().execute()
        await databaseConnection().getRepository('platform').createQueryBuilder().delete().execute()
        await databaseConnection().getRepository('user').createQueryBuilder().delete().execute()
        await databaseConnection().getRepository('user_identity').createQueryBuilder().delete().execute()
    })

    afterEach(() => {
        globalThis.fetch = originalFetch
        clearEntraEnv()
    })

    async function startAuthorize() {
        const res = await app!.inject({
            method: 'GET',
            url: '/api/v1/authn/entra/authorize',
        })
        expect(res.statusCode).toBe(StatusCodes.MOVED_TEMPORARILY)
        const location = new URL(res.headers.location as string)
        const bindingCookie = extractCookieValue(res.headers['set-cookie'], 'ap_entra_binding')
        const state = location.searchParams.get('state')!
        const nonce = location.searchParams.get('nonce')!
        const codeChallenge = location.searchParams.get('code_challenge')!
        const codeChallengeMethod = location.searchParams.get('code_challenge_method')!
        return { res, location, bindingCookie, state, nonce, codeChallenge, codeChallengeMethod }
    }

    function mockEntraEndpoints(opts: {
        idToken: string
        jwksKeys?: Record<string, unknown>[]
        onTokenRequest?: (body: URLSearchParams) => void
    }) {
        const jwksKeys = opts.jwksKeys ?? [primaryKey.jwk]
        return vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
            const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
            if (url === `https://login.microsoftonline.com/${TEST_TENANT_ID}/oauth2/v2.0/token`) {
                const body = new URLSearchParams(String(init?.body ?? ''))
                opts.onTokenRequest?.(body)
                return new Response(JSON.stringify({ id_token: opts.idToken, token_type: 'Bearer' }), {
                    status: 200,
                    headers: { 'content-type': 'application/json' },
                })
            }
            if (url === `https://login.microsoftonline.com/${TEST_TENANT_ID}/discovery/v2.0/keys`) {
                return new Response(JSON.stringify({ keys: jwksKeys }), {
                    status: 200,
                    headers: { 'content-type': 'application/json' },
                })
            }
            return originalFetch(input, init)
        })
    }

    it('redirects /authorize to Entra with PKCE S256, nonce, state, trailing-slash-free redirect_uri, and binding cookie', async () => {
        const { res, location, bindingCookie, state, nonce, codeChallenge, codeChallengeMethod } = await startAuthorize()

        expect(location.origin).toBe('https://login.microsoftonline.com')
        expect(location.pathname).toBe(`/${TEST_TENANT_ID}/oauth2/v2.0/authorize`)
        expect(location.searchParams.get('client_id')).toBe(TEST_CLIENT_ID)
        expect(location.searchParams.get('response_type')).toBe('code')
        expect(location.searchParams.get('redirect_uri')).toBe('http://localhost:4200/api/v1/authn/entra/callback')
        expect(codeChallengeMethod).toBe('S256')
        expect(codeChallenge.length).toBeGreaterThan(20)
        expect(state.length).toBeGreaterThan(20)
        expect(nonce.length).toBeGreaterThan(20)
        expect(bindingCookie).toBeTruthy()

        const rawSetCookie = String(res.headers['set-cookie'])
        expect(rawSetCookie).toContain('HttpOnly')
        expect(rawSetCookie).toContain('SameSite=Lax')
        expect(rawSetCookie).toContain('Path=/api/v1/authn/entra')
    })

    it('rejects /callback with 403 and consumes Redis state when binding cookie is missing or tampered', async () => {
        const { state, bindingCookie } = await startAuthorize()

        const missingCookieRes = await app!.inject({
            method: 'GET',
            url: `/api/v1/authn/entra/callback?code=auth-code-1&state=${encodeURIComponent(state)}`,
        })
        expect(missingCookieRes.statusCode).toBe(StatusCodes.FORBIDDEN)

        // State must already be consumed by GETDEL even after failed cookie check
        const redis = await redisConnections.useExisting()
        expect(await redis.get(`ap:entra:state:${state}`)).toBeNull()

        const replayWithValidCookie = await app!.inject({
            method: 'GET',
            url: `/api/v1/authn/entra/callback?code=auth-code-1&state=${encodeURIComponent(state)}`,
            headers: { cookie: `ap_entra_binding=${bindingCookie}` },
        })
        expect(replayWithValidCookie.statusCode).toBe(StatusCodes.FORBIDDEN)

        const secondAuth = await startAuthorize()
        const tamperedCookieRes = await app!.inject({
            method: 'GET',
            url: `/api/v1/authn/entra/callback?code=auth-code-2&state=${encodeURIComponent(secondAuth.state)}`,
            headers: { cookie: 'ap_entra_binding=tampered-short' },
        })
        expect(tamperedCookieRes.statusCode).toBe(StatusCodes.FORBIDDEN)

        const emptyCookieAuth = await startAuthorize()
        const emptyCookieRes = await app!.inject({
            method: 'GET',
            url: `/api/v1/authn/entra/callback?code=auth-code-3&state=${encodeURIComponent(emptyCookieAuth.state)}`,
            headers: { cookie: 'ap_entra_binding=' },
        })
        expect(emptyCookieRes.statusCode).toBe(StatusCodes.FORBIDDEN)

        const malformedCookieAuth = await startAuthorize()
        const malformedCookieRes = await app!.inject({
            method: 'GET',
            url: `/api/v1/authn/entra/callback?code=auth-code-4&state=${encodeURIComponent(malformedCookieAuth.state)}`,
            headers: { cookie: 'ap_entra_binding=%E0%A4%A' },
        })
        expect(malformedCookieRes.statusCode).toBe(StatusCodes.FORBIDDEN)
        expect(await databaseConnection().getRepository('user_identity').count()).toBe(0)
    })

    it('rejects /callback with 403 and creates zero DB rows on wrong tid, wrong nonce, non-string nonce, or disallowed domain', async () => {
        const cases = [
            {
                label: 'wrong tid',
                claims: (nonce: string) => ({
                    sub: 'sub-1',
                    tid: '99999999-9999-4999-8999-999999999999',
                    nonce,
                    email: 'alice@tridentspatial.com',
                    given_name: 'Alice',
                    family_name: 'Smith',
                }),
            },
            {
                label: 'wrong nonce',
                claims: () => ({
                    sub: 'sub-2',
                    tid: TEST_TENANT_ID,
                    nonce: 'wrong-nonce-value',
                    email: 'alice@tridentspatial.com',
                    given_name: 'Alice',
                    family_name: 'Smith',
                }),
            },
            {
                label: 'non-string nonce',
                claims: () => ({
                    sub: 'sub-3',
                    tid: TEST_TENANT_ID,
                    nonce: { nested: true },
                    email: 'alice@tridentspatial.com',
                    given_name: 'Alice',
                    family_name: 'Smith',
                }),
            },
            {
                label: 'missing nonce',
                claims: () => ({
                    sub: 'sub-3a',
                    tid: TEST_TENANT_ID,
                    email: 'alice@tridentspatial.com',
                    given_name: 'Alice',
                    family_name: 'Smith',
                }),
            },
            {
                label: 'empty nonce',
                claims: () => ({
                    sub: 'sub-3b',
                    tid: TEST_TENANT_ID,
                    nonce: '',
                    email: 'alice@tridentspatial.com',
                    given_name: 'Alice',
                    family_name: 'Smith',
                }),
            },
            {
                label: 'short length-mismatched nonce',
                claims: () => ({
                    sub: 'sub-3c',
                    tid: TEST_TENANT_ID,
                    nonce: 'short',
                    email: 'alice@tridentspatial.com',
                    given_name: 'Alice',
                    family_name: 'Smith',
                }),
            },
            {
                label: 'long length-mismatched nonce',
                claims: () => ({
                    sub: 'sub-3d',
                    tid: TEST_TENANT_ID,
                    nonce: 'x'.repeat(120),
                    email: 'alice@tridentspatial.com',
                    given_name: 'Alice',
                    family_name: 'Smith',
                }),
            },
            {
                label: 'disallowed domain evil.com',
                claims: (nonce: string) => ({
                    sub: 'sub-4',
                    tid: TEST_TENANT_ID,
                    nonce,
                    email: 'alice@evil.com',
                    given_name: 'Alice',
                    family_name: 'Smith',
                }),
            },
            {
                label: 'lookalike domain tridentspatial.com.evil.com',
                claims: (nonce: string) => ({
                    sub: 'sub-5',
                    tid: TEST_TENANT_ID,
                    nonce,
                    email: 'alice@tridentspatial.com.evil.com',
                    given_name: 'Alice',
                    family_name: 'Smith',
                }),
            },
        ]

        for (const testCase of cases) {
            const { state, nonce, bindingCookie } = await startAuthorize()
            const idToken = jwt.sign(
                testCase.claims(nonce),
                primaryKey.privateKeyPem,
                {
                    algorithm: 'RS256',
                    keyid: primaryKey.kid,
                    issuer: `https://login.microsoftonline.com/${TEST_TENANT_ID}/v2.0`,
                    audience: TEST_CLIENT_ID,
                    expiresIn: '5m',
                },
            )
            mockEntraEndpoints({ idToken })

            const res = await app!.inject({
                method: 'GET',
                url: `/api/v1/authn/entra/callback?code=auth-code&state=${encodeURIComponent(state)}`,
                headers: { cookie: `ap_entra_binding=${bindingCookie}` },
            })
            expect(res.statusCode, testCase.label).toBe(StatusCodes.FORBIDDEN)
        }

        expect(await databaseConnection().getRepository('user_identity').count()).toBe(0)
        expect(await databaseConnection().getRepository('user').count()).toBe(0)
        expect(await databaseConnection().getRepository('platform').count()).toBe(0)
    })

    it('rejects /callback with 403 and zero DB rows on alg downgrade (none/HS256), unknown kid, and wrong iss/aud', async () => {
        const buildUnsignedJwt = (payload: Record<string, unknown>, header: Record<string, unknown>): string => {
            const h = Buffer.from(JSON.stringify(header)).toString('base64url')
            const p = Buffer.from(JSON.stringify(payload)).toString('base64url')
            return `${h}.${p}.`
        }

        const tokenBuilders: Array<{ label: string, makeToken: (nonce: string) => string }> = [
            {
                label: 'alg=none downgrade',
                makeToken: (nonce) =>
                    buildUnsignedJwt(
                        {
                            sub: 'sub-alg-none',
                            tid: TEST_TENANT_ID,
                            nonce,
                            email: 'alice@tridentspatial.com',
                            iss: `https://login.microsoftonline.com/${TEST_TENANT_ID}/v2.0`,
                            aud: TEST_CLIENT_ID,
                        },
                        { alg: 'none', typ: 'JWT', kid: primaryKey.kid },
                    ),
            },
            {
                label: 'alg=HS256 downgrade',
                makeToken: (nonce) =>
                    jwt.sign(
                        {
                            sub: 'sub-alg-hs256',
                            tid: TEST_TENANT_ID,
                            nonce,
                            email: 'alice@tridentspatial.com',
                        },
                        'hmac-secret-attempt',
                        {
                            algorithm: 'HS256',
                            keyid: primaryKey.kid,
                            issuer: `https://login.microsoftonline.com/${TEST_TENANT_ID}/v2.0`,
                            audience: TEST_CLIENT_ID,
                            expiresIn: '5m',
                        },
                    ),
            },
            {
                label: 'unknown kid not in JWKS',
                makeToken: (nonce) =>
                    jwt.sign(
                        {
                            sub: 'sub-bad-kid',
                            tid: TEST_TENANT_ID,
                            nonce,
                            email: 'alice@tridentspatial.com',
                        },
                        primaryKey.privateKeyPem,
                        {
                            algorithm: 'RS256',
                            keyid: 'unknown-kid-999',
                            issuer: `https://login.microsoftonline.com/${TEST_TENANT_ID}/v2.0`,
                            audience: TEST_CLIENT_ID,
                            expiresIn: '5m',
                        },
                    ),
            },
            {
                label: 'wrong issuer',
                makeToken: (nonce) =>
                    jwt.sign(
                        {
                            sub: 'sub-bad-iss',
                            tid: TEST_TENANT_ID,
                            nonce,
                            email: 'alice@tridentspatial.com',
                        },
                        primaryKey.privateKeyPem,
                        {
                            algorithm: 'RS256',
                            keyid: primaryKey.kid,
                            issuer: 'https://evil.example.com/v2.0',
                            audience: TEST_CLIENT_ID,
                            expiresIn: '5m',
                        },
                    ),
            },
            {
                label: 'wrong audience',
                makeToken: (nonce) =>
                    jwt.sign(
                        {
                            sub: 'sub-bad-aud',
                            tid: TEST_TENANT_ID,
                            nonce,
                            email: 'alice@tridentspatial.com',
                        },
                        primaryKey.privateKeyPem,
                        {
                            algorithm: 'RS256',
                            keyid: primaryKey.kid,
                            issuer: `https://login.microsoftonline.com/${TEST_TENANT_ID}/v2.0`,
                            audience: 'wrong-client-id',
                            expiresIn: '5m',
                        },
                    ),
            },
        ]

        for (const testCase of tokenBuilders) {
            const { state, nonce, bindingCookie } = await startAuthorize()
            mockEntraEndpoints({ idToken: testCase.makeToken(nonce) })

            const res = await app!.inject({
                method: 'GET',
                url: `/api/v1/authn/entra/callback?code=auth-code&state=${encodeURIComponent(state)}`,
                headers: { cookie: `ap_entra_binding=${bindingCookie}` },
            })
            expect(res.statusCode, testCase.label).toBe(StatusCodes.FORBIDDEN)
        }

        expect(await databaseConnection().getRepository('user_identity').count()).toBe(0)
        expect(await databaseConnection().getRepository('user').count()).toBe(0)
        expect(await databaseConnection().getRepository('platform').count()).toBe(0)
    })

    it('bootstraps first Platform ADMIN + Project, refreshes JWKS once on unknown kid, issues single-use entraExchange code, and joins second user as MEMBER', async () => {
        // 1. First user (empty DB) with rotated kid to test JWKS cache refresh on unknown kid
        const firstAuth = await startAuthorize()
        const firstIdToken = jwt.sign(
            {
                sub: 'entra-admin-sub',
                tid: TEST_TENANT_ID,
                nonce: firstAuth.nonce,
                email: 'admin@tridentspatial.com',
                given_name: 'Ada',
                family_name: 'Lovelace',
            },
            rotatedKey.privateKeyPem,
            {
                algorithm: 'RS256',
                keyid: rotatedKey.kid,
                issuer: `https://login.microsoftonline.com/${TEST_TENANT_ID}/v2.0`,
                audience: TEST_CLIENT_ID,
                expiresIn: '5m',
            },
        )
        let capturedVerifier = ''
        let capturedRedirectUri = ''
        mockEntraEndpoints({
            idToken: firstIdToken,
            jwksKeys: [primaryKey.jwk, rotatedKey.jwk],
            onTokenRequest: (body) => {
                capturedVerifier = body.get('code_verifier') ?? ''
                capturedRedirectUri = body.get('redirect_uri') ?? ''
            },
        })

        const firstCallback = await app!.inject({
            method: 'GET',
            url: `/api/v1/authn/entra/callback?code=entra-code-1&state=${encodeURIComponent(firstAuth.state)}`,
            headers: { cookie: `ap_entra_binding=${firstAuth.bindingCookie}` },
        })
        expect(firstCallback.statusCode).toBe(StatusCodes.MOVED_TEMPORARILY)
        expect(capturedRedirectUri).toBe('http://localhost:4200/api/v1/authn/entra/callback')
        expect(createHash('sha256').update(capturedVerifier).digest('base64url')).toBe(firstAuth.codeChallenge)

        const redirectLocation = new URL(firstCallback.headers.location as string)
        expect(redirectLocation.origin).toBe('http://localhost:4200')
        expect(redirectLocation.pathname).toBe('/sign-in')
        const exchangeCode = redirectLocation.searchParams.get('entraExchange')!
        expect(exchangeCode).toMatch(/^[0-9a-f]{64}$/)
        expect(redirectLocation.search).not.toContain('.')

        // Exchange code once -> 200 AuthenticationResponse
        const exchangeRes = await app!.inject({
            method: 'POST',
            url: '/api/v1/authn/entra/exchange',
            body: { code: exchangeCode },
        })
        expect(exchangeRes.statusCode).toBe(StatusCodes.OK)
        const firstSession = exchangeRes.json()
        expect(firstSession.email).toBe('admin@tridentspatial.com')
        expect(firstSession.platformRole).toBe(PlatformRole.ADMIN)
        expect(firstSession.platformId).toBeTruthy()
        expect(firstSession.projectId).toBeTruthy()
        expect(firstSession.token).toBeTruthy()

        // Replay of consumed exchange code -> 401
        const replayRes = await app!.inject({
            method: 'POST',
            url: '/api/v1/authn/entra/exchange',
            body: { code: exchangeCode },
        })
        expect(replayRes.statusCode).toBe(StatusCodes.UNAUTHORIZED)

        // 2. Second teammate joins existing platform as MEMBER
        const secondAuth = await startAuthorize()
        const secondIdToken = jwt.sign(
            {
                sub: 'entra-member-sub',
                tid: TEST_TENANT_ID,
                nonce: secondAuth.nonce,
                preferred_username: 'teammate@tridentspatial.com',
                name: 'Grace Hopper',
            },
            primaryKey.privateKeyPem,
            {
                algorithm: 'RS256',
                keyid: primaryKey.kid,
                issuer: `https://login.microsoftonline.com/${TEST_TENANT_ID}/v2.0`,
                audience: TEST_CLIENT_ID,
                expiresIn: '5m',
            },
        )
        mockEntraEndpoints({ idToken: secondIdToken, jwksKeys: [primaryKey.jwk, rotatedKey.jwk] })

        const secondCallback = await app!.inject({
            method: 'GET',
            url: `/api/v1/authn/entra/callback?code=entra-code-2&state=${encodeURIComponent(secondAuth.state)}`,
            headers: { cookie: `ap_entra_binding=${secondAuth.bindingCookie}` },
        })
        expect(secondCallback.statusCode).toBe(StatusCodes.MOVED_TEMPORARILY)
        const secondCode = new URL(secondCallback.headers.location as string).searchParams.get('entraExchange')!
        const secondExchange = await app!.inject({
            method: 'POST',
            url: '/api/v1/authn/entra/exchange',
            body: { code: secondCode },
        })
        expect(secondExchange.statusCode).toBe(StatusCodes.OK)
        const secondSession = secondExchange.json()
        expect(secondSession.email).toBe('teammate@tridentspatial.com')
        expect(secondSession.platformId).toBe(firstSession.platformId)
        expect(secondSession.platformRole).toBe(PlatformRole.MEMBER)
        expect(secondSession.projectId).toBeTruthy()
        expect(await databaseConnection().getRepository('platform').count()).toBe(1)

        // 3. Pre-existing identity resolves cleanly without duplication
        const preExisting = await userIdentityService(app!.log).create({
            email: 'existing@tridentspatial.com',
            firstName: 'Existing',
            lastName: 'User',
            password: 'pre-existing-password',
            provider: UserIdentityProvider.EMAIL,
            verified: true,
            trackEvents: false,
            newsLetter: false,
        })
        const thirdAuth = await startAuthorize()
        const thirdIdToken = jwt.sign(
            {
                sub: 'entra-existing-sub',
                tid: TEST_TENANT_ID,
                nonce: thirdAuth.nonce,
                email: 'existing@tridentspatial.com',
            },
            primaryKey.privateKeyPem,
            {
                algorithm: 'RS256',
                keyid: primaryKey.kid,
                issuer: `https://login.microsoftonline.com/${TEST_TENANT_ID}/v2.0`,
                audience: TEST_CLIENT_ID,
                expiresIn: '5m',
            },
        )
        mockEntraEndpoints({ idToken: thirdIdToken, jwksKeys: [primaryKey.jwk, rotatedKey.jwk] })

        const thirdCallback = await app!.inject({
            method: 'GET',
            url: `/api/v1/authn/entra/callback?code=entra-code-3&state=${encodeURIComponent(thirdAuth.state)}`,
            headers: { cookie: `ap_entra_binding=${thirdAuth.bindingCookie}` },
        })
        expect(thirdCallback.statusCode).toBe(StatusCodes.MOVED_TEMPORARILY)
        const thirdCode = new URL(thirdCallback.headers.location as string).searchParams.get('entraExchange')!
        const thirdExchange = await app!.inject({
            method: 'POST',
            url: '/api/v1/authn/entra/exchange',
            body: { code: thirdCode },
        })
        expect(thirdExchange.statusCode).toBe(StatusCodes.OK)
        expect(thirdExchange.json().email).toBe('existing@tridentspatial.com')
        expect(thirdExchange.json().platformId).toBe(firstSession.platformId)
        expect(thirdExchange.json().platformRole).toBe(PlatformRole.MEMBER)
        const matchingIdentities = await databaseConnection().getRepository('user_identity').findBy({ email: 'existing@tridentspatial.com' })
        expect(matchingIdentities).toHaveLength(1)
        expect(matchingIdentities[0].id).toBe(preExisting.id)
    })

    it('exposes ENTRA_SSO_ENABLED and PASSWORD_AUTH_DISABLED flags and gates all 5 password/OTP routes with 403', async () => {
        process.env.AP_ENTRA_ENABLED = 'true'
        process.env.AP_PASSWORD_AUTH_DISABLED = 'true'

        const flagsRes = await app!.inject({ method: 'GET', url: '/api/v1/flags' })
        expect(flagsRes.statusCode).toBe(StatusCodes.OK)
        expect(flagsRes.json()[ApFlagId.ENTRA_SSO_ENABLED]).toBe(true)
        expect(flagsRes.json()[ApFlagId.PASSWORD_AUTH_DISABLED]).toBe(true)

        const signUpRes = await app!.inject({
            method: 'POST',
            url: '/api/v1/authentication/sign-up',
            body: createMockSignUpRequest({ email: 'blocked@tridentspatial.com' }),
        })
        expect(signUpRes.statusCode).toBe(StatusCodes.FORBIDDEN)
        expect(signUpRes.json().code).toBe(ErrorCode.PASSWORD_AUTH_DISABLED)

        const signInRes = await app!.inject({
            method: 'POST',
            url: '/api/v1/authentication/sign-in',
            body: createMockSignInRequest({ email: 'blocked@tridentspatial.com' }),
        })
        expect(signInRes.statusCode).toBe(StatusCodes.FORBIDDEN)
        expect(signInRes.json().code).toBe(ErrorCode.PASSWORD_AUTH_DISABLED)

        const otpCreateRes = await app!.inject({
            method: 'POST',
            url: '/api/v1/otp',
            body: { email: 'blocked@tridentspatial.com', type: 'PASSWORD_RESET' },
        })
        expect(otpCreateRes.statusCode).toBe(StatusCodes.FORBIDDEN)
        expect(otpCreateRes.json().code).toBe(ErrorCode.PASSWORD_AUTH_DISABLED)

        // Passwordless controller is only mounted in CLOUD edition when Turnstile is configured,
        // so mount it directly on an isolated Fastify instance to verify its 403 gate as well.
        const passwordlessApp = fastify()
        passwordlessApp.setValidatorCompiler(validatorCompiler)
        passwordlessApp.setSerializerCompiler(serializerCompiler)
        passwordlessApp.setErrorHandler(errorHandler)
        await passwordlessApp.register(passwordlessAuthController, { prefix: '/api/v1/authentication' })

        const otpRequestRes = await passwordlessApp.inject({
            method: 'POST',
            url: '/api/v1/authentication/otp/request',
            body: { email: 'blocked@tridentspatial.com' },
        })
        expect(otpRequestRes.statusCode).toBe(StatusCodes.FORBIDDEN)
        expect(otpRequestRes.json().code).toBe(ErrorCode.PASSWORD_AUTH_DISABLED)

        const otpVerifyRes = await passwordlessApp.inject({
            method: 'POST',
            url: '/api/v1/authentication/otp/verify',
            body: { email: 'blocked@tridentspatial.com', code: '123456' },
        })
        expect(otpVerifyRes.statusCode).toBe(StatusCodes.FORBIDDEN)
        expect(otpVerifyRes.json().code).toBe(ErrorCode.PASSWORD_AUTH_DISABLED)

        await passwordlessApp.close()
    })
})
