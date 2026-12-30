import { createHash, createPublicKey, JsonWebKey, randomBytes, timingSafeEqual } from 'node:crypto'
import { ActivepiecesError, ErrorCode, isNil } from '@activepieces/core-utils'
import { ApFlagId, AuthenticationResponse, UserIdentityProvider } from '@activepieces/shared'
import { FastifyBaseLogger } from 'fastify'
import { redisConnections } from '../../database/redis-connections'
import { flagService } from '../../flags/flag.service'
import { JwtSignAlgorithm, jwtUtils } from '../../helper/jwt-utils'
import { system } from '../../helper/system/system'
import { AppSystemProp } from '../../helper/system/system-props'
import { platformService } from '../../platform/platform.service'
import { userService } from '../../user/user-service'
import { authenticationUtils } from '../authentication-utils'
import { signupNames } from '../lib/signup-names'
import { userIdentityService } from '../user-identity/user-identity-service'
import { isEntraDomainAllowed, loadEntraOidcConfig } from './entra-oidc.config'

const STATE_TTL_SECONDS = 600
const EXCHANGE_TTL_SECONDS = 30
const STATE_KEY_PREFIX = 'ap:entra:state:'
const EXCHANGE_KEY_PREFIX = 'ap:entra:exchange:'
const MAX_CACHED_TENANTS = 10

const jwksCache = new Map<string, Map<string, string>>()

export const entraOidcService = (log: FastifyBaseLogger): EntraOidcService => ({
    async createAuthorizeRedirect(): Promise<AuthorizeRedirectResult> {
        const config = loadEntraOidcConfig()
        if (isNil(config)) {
            throw new ActivepiecesError({
                code: ErrorCode.AUTHORIZATION,
                params: { message: 'Entra OIDC SSO is not enabled' },
            })
        }

        const frontendUrl = getNormalizedFrontendUrl()
        const state = randomBytes(32).toString('base64url')
        const nonce = randomBytes(32).toString('base64url')
        const codeVerifier = randomBytes(32).toString('base64url')
        const codeChallenge = createHash('sha256').update(codeVerifier).digest('base64url')
        const browserBinding = randomBytes(32).toString('base64url')
        const browserHash = createHash('sha256').update(browserBinding).digest('base64url')

        const redis = await redisConnections.useExisting()
        const statePayload: StoredOidcState = {
            nonce,
            codeVerifier,
            browserHash,
        }
        await redis.set(`${STATE_KEY_PREFIX}${state}`, JSON.stringify(statePayload), 'EX', STATE_TTL_SECONDS)

        const authorizeUrl = new URL(`https://login.microsoftonline.com/${config.tenantId}/oauth2/v2.0/authorize`)
        authorizeUrl.searchParams.set('client_id', config.clientId)
        authorizeUrl.searchParams.set('response_type', 'code')
        authorizeUrl.searchParams.set('redirect_uri', `${frontendUrl}/api/v1/authn/entra/callback`)
        authorizeUrl.searchParams.set('response_mode', 'query')
        authorizeUrl.searchParams.set('scope', 'openid profile email')
        authorizeUrl.searchParams.set('state', state)
        authorizeUrl.searchParams.set('nonce', nonce)
        authorizeUrl.searchParams.set('code_challenge', codeChallenge)
        authorizeUrl.searchParams.set('code_challenge_method', 'S256')

        return {
            redirectUrl: authorizeUrl.toString(),
            browserBinding,
            isSecure: frontendUrl.startsWith('https://'),
        }
    },

    async handleCallback(params: HandleCallbackParams): Promise<string> {
        const config = loadEntraOidcConfig()
        if (isNil(config)) {
            throw new ActivepiecesError({
                code: ErrorCode.AUTHORIZATION,
                params: { message: 'Entra OIDC SSO is not enabled' },
            })
        }

        const frontendUrl = getNormalizedFrontendUrl()
        const { code, state, bindingCookie } = params
        if (typeof state !== 'string' || state.length === 0) {
            throw forbiddenOidcError('Missing OIDC state')
        }

        const redis = await redisConnections.useExisting()
        const rawState = await redis.getdel(`${STATE_KEY_PREFIX}${state}`)
        if (isNil(rawState)) {
            throw forbiddenOidcError('Invalid or expired OIDC state')
        }

        const parsedState = parseStoredState(rawState)
        if (isNil(parsedState)) {
            throw forbiddenOidcError('Corrupted OIDC state')
        }

        if (!verifyBrowserBinding(bindingCookie, parsedState.browserHash)) {
            throw forbiddenOidcError('Invalid or missing OIDC binding cookie')
        }

        if (typeof code !== 'string' || code.length === 0) {
            throw forbiddenOidcError('Missing authorization code')
        }

        const tokenResponse = await exchangeAuthorizationCode({
            tenantId: config.tenantId,
            clientId: config.clientId,
            clientSecret: config.clientSecret,
            code,
            redirectUri: `${frontendUrl}/api/v1/authn/entra/callback`,
            codeVerifier: parsedState.codeVerifier,
        })

        const decoded = decodeIdTokenHeader(tokenResponse.id_token)
        const pem = await getSigningKeyPem({
            tenantId: config.tenantId,
            kid: decoded.kid,
        })

        const payload = await verifyIdToken({
            idToken: tokenResponse.id_token,
            pem,
            tenantId: config.tenantId,
            clientId: config.clientId,
        })

        if (!verifyTimingSafeUtf8(payload.nonce, parsedState.nonce)) {
            throw forbiddenOidcError('OIDC nonce mismatch')
        }

        if (payload.tid !== config.tenantId) {
            throw forbiddenOidcError('OIDC tenant mismatch')
        }

        const rawEmail = extractEmailFromClaims(payload)
        if (rawEmail.length === 0) {
            throw forbiddenOidcError('OIDC token missing email claim')
        }
        const email = rawEmail.toLowerCase()
        if (!isEntraDomainAllowed(email, config.allowedDomains)) {
            throw new ActivepiecesError({
                code: ErrorCode.DOMAIN_NOT_ALLOWED,
                params: {
                    domain: email.split('@')[1] ?? '',
                },
            })
        }

        const authResponse = await provisionOrResolveUser({
            log,
            email,
            claims: payload,
        })

        const exchangeCode = randomBytes(32).toString('hex')
        await redis.set(
            `${EXCHANGE_KEY_PREFIX}${exchangeCode}`,
            JSON.stringify(authResponse),
            'EX',
            EXCHANGE_TTL_SECONDS,
        )

        return `${frontendUrl}/sign-in?entraExchange=${exchangeCode}`
    },

    async exchangeCode(code: string): Promise<AuthenticationResponse> {
        const redis = await redisConnections.useExisting()
        const raw = await redis.getdel(`${EXCHANGE_KEY_PREFIX}${code}`)
        if (isNil(raw)) {
            throw new ActivepiecesError({
                code: ErrorCode.INVALID_CREDENTIALS,
                params: null,
            })
        }
        return JSON.parse(raw) as AuthenticationResponse
    },
})

function getNormalizedFrontendUrl(): string {
    return system.getOrThrow(AppSystemProp.FRONTEND_URL).replace(/\/+$/, '')
}

function forbiddenOidcError(message: string): ActivepiecesError {
    return new ActivepiecesError({
        code: ErrorCode.AUTHORIZATION,
        params: { message },
    })
}

function parseStoredState(raw: string): StoredOidcState | null {
    try {
        const parsed: unknown = JSON.parse(raw)
        if (typeof parsed !== 'object' || parsed === null) {
            return null
        }
        const candidate = parsed as Partial<StoredOidcState>
        if (
            typeof candidate.nonce !== 'string' ||
            typeof candidate.codeVerifier !== 'string' ||
            typeof candidate.browserHash !== 'string'
        ) {
            return null
        }
        return {
            nonce: candidate.nonce,
            codeVerifier: candidate.codeVerifier,
            browserHash: candidate.browserHash,
        }
    }
    catch {
        return null
    }
}

function verifyBrowserBinding(bindingCookie: string | undefined, expectedBrowserHash: string): boolean {
    if (typeof bindingCookie !== 'string' || bindingCookie.length === 0) {
        return false
    }
    const actualDigest = createHash('sha256').update(bindingCookie).digest()
    const expectedDigest = Buffer.from(expectedBrowserHash, 'base64url')
    if (actualDigest.length === 0 || actualDigest.length !== expectedDigest.length) {
        return false
    }
    return timingSafeEqual(actualDigest, expectedDigest)
}

function verifyTimingSafeUtf8(actual: unknown, expected: string): boolean {
    if (typeof actual !== 'string' || actual.length === 0 || expected.length === 0) {
        return false
    }
    const actualBuf = Buffer.from(actual, 'utf8')
    const expectedBuf = Buffer.from(expected, 'utf8')
    if (actualBuf.length !== expectedBuf.length) {
        return false
    }
    return timingSafeEqual(actualBuf, expectedBuf)
}

async function exchangeAuthorizationCode(params: ExchangeTokenParams): Promise<{ id_token: string }> {
    const body = new URLSearchParams({
        client_id: params.clientId,
        client_secret: params.clientSecret,
        grant_type: 'authorization_code',
        code: params.code,
        redirect_uri: params.redirectUri,
        code_verifier: params.codeVerifier,
    })

    const response = await globalThis.fetch(
        `https://login.microsoftonline.com/${params.tenantId}/oauth2/v2.0/token`,
        {
            method: 'POST',
            headers: {
                'content-type': 'application/x-www-form-urlencoded',
            },
            body: body.toString(),
        },
    )
    if (!response.ok) {
        throw forbiddenOidcError(`Entra token exchange failed with status ${response.status}`)
    }

    const json = (await response.json()) as { id_token?: unknown }
    if (typeof json.id_token !== 'string' || json.id_token.length === 0) {
        throw forbiddenOidcError('Entra token response missing id_token')
    }
    return { id_token: json.id_token }
}

function decodeIdTokenHeader(idToken: string): { kid: string } {
    const decoded = jwtUtils.decode<EntraIdTokenClaims>({ jwt: idToken })
    if (
        isNil(decoded) ||
        isNil(decoded.header) ||
        decoded.header.alg !== JwtSignAlgorithm.RS256 ||
        typeof decoded.header.kid !== 'string' ||
        decoded.header.kid.length === 0
    ) {
        throw forbiddenOidcError('Invalid Entra id_token header')
    }
    return { kid: decoded.header.kid }
}

async function getSigningKeyPem(params: { tenantId: string, kid: string }): Promise<string> {
    const cachedTenant = jwksCache.get(params.tenantId)
    const cachedPem = cachedTenant?.get(params.kid)
    if (!isNil(cachedPem)) {
        return cachedPem
    }

    const refreshed = await fetchTenantJwks(params.tenantId)
    if (jwksCache.size >= MAX_CACHED_TENANTS && !jwksCache.has(params.tenantId)) {
        const oldestKey = jwksCache.keys().next().value
        if (!isNil(oldestKey)) {
            jwksCache.delete(oldestKey)
        }
    }
    jwksCache.set(params.tenantId, refreshed)

    const pem = refreshed.get(params.kid)
    if (isNil(pem)) {
        throw forbiddenOidcError('Entra signing key not found in tenant JWKS')
    }
    return pem
}

async function fetchTenantJwks(tenantId: string): Promise<Map<string, string>> {
    const response = await globalThis.fetch(
        `https://login.microsoftonline.com/${tenantId}/discovery/v2.0/keys`,
    )
    if (!response.ok) {
        throw forbiddenOidcError(`Failed to fetch Entra JWKS (${response.status})`)
    }
    const body = (await response.json()) as { keys?: unknown }
    if (!Array.isArray(body.keys)) {
        throw forbiddenOidcError('Invalid Entra JWKS payload')
    }

    const map = new Map<string, string>()
    for (const rawKey of body.keys) {
        if (typeof rawKey !== 'object' || rawKey === null) {
            continue
        }
        const jwk = rawKey as EntraJwk
        if (
            jwk.kty === 'RSA' &&
            (jwk.use === undefined || jwk.use === 'sig') &&
            typeof jwk.kid === 'string' &&
            jwk.kid.length > 0
        ) {
            try {
                const pem = createPublicKey({
                    key: jwk as JsonWebKey,
                    format: 'jwk',
                }).export({
                    type: 'spki',
                    format: 'pem',
                }).toString()
                map.set(jwk.kid, pem)
            }
            catch {
                // Skip malformed JWK entries
            }
        }
    }
    return map
}

async function verifyIdToken(params: {
    idToken: string
    pem: string
    tenantId: string
    clientId: string
}): Promise<EntraIdTokenClaims> {
    try {
        return await jwtUtils.decodeAndVerify<EntraIdTokenClaims>({
            jwt: params.idToken,
            key: params.pem,
            algorithm: JwtSignAlgorithm.RS256,
            issuer: `https://login.microsoftonline.com/${params.tenantId}/v2.0`,
            audience: params.clientId,
        })
    }
    catch {
        throw forbiddenOidcError('Entra id_token verification failed')
    }
}

function extractEmailFromClaims(claims: EntraIdTokenClaims): string {
    if (typeof claims.email === 'string' && claims.email.trim().length > 0) {
        return claims.email.trim()
    }
    if (typeof claims.preferred_username === 'string' && claims.preferred_username.trim().length > 0) {
        return claims.preferred_username.trim()
    }
    return ''
}

function extractNamesFromClaims(email: string, claims: EntraIdTokenClaims): { firstName: string, lastName: string } {
    if (typeof claims.given_name === 'string' && claims.given_name.trim().length > 0) {
        return {
            firstName: claims.given_name.trim(),
            lastName: typeof claims.family_name === 'string' ? claims.family_name.trim() : '',
        }
    }
    if (typeof claims.name === 'string' && claims.name.trim().length > 0) {
        return signupNames.splitFullName({ fullName: claims.name, email })
    }
    return {
        firstName: signupNames.firstNameFromEmail(email),
        lastName: '',
    }
}

async function provisionOrResolveUser(params: {
    log: FastifyBaseLogger
    email: string
    claims: EntraIdTokenClaims
}): Promise<AuthenticationResponse> {
    const { log, email, claims } = params
    let identity = await userIdentityService(log).getIdentityByEmail(email)
    if (isNil(identity)) {
        const { firstName, lastName } = extractNamesFromClaims(email, claims)
        identity = await userIdentityService(log).create({
            email,
            firstName,
            lastName,
            password: randomBytes(64).toString('base64url'),
            provider: UserIdentityProvider.GOOGLE,
            verified: true,
            trackEvents: false,
            newsLetter: false,
        })
    }
    else if (!identity.verified) {
        identity = await userIdentityService(log).verifyAndDiscardPassword(identity.id)
    }

    const oldestPlatform = await platformService(log).getOldestPlatform()
    if (isNil(oldestPlatform)) {
        const { response } = await platformService(log).createPlatformWithProject({
            identityId: identity.id,
            name: signupNames.platformNameFromSignup({
                firstName: identity.firstName,
                email: identity.email,
            }),
            invalidatePreviousTokens: false,
            isFirstPlatform: true,
            callerTokenVersion: undefined,
        })
        await flagService(log).save({ id: ApFlagId.USER_CREATED, value: true })
        return response
    }

    const { user } = await userService(log).getOrCreateWithProject({
        identity,
        platformId: oldestPlatform.id,
    })
    await flagService(log).save({ id: ApFlagId.USER_CREATED, value: true })
    return authenticationUtils(log).getProjectAndToken({
        userId: user.id,
        platformId: oldestPlatform.id,
        projectId: null,
    })
}

type EntraOidcService = {
    createAuthorizeRedirect: () => Promise<AuthorizeRedirectResult>
    handleCallback: (params: HandleCallbackParams) => Promise<string>
    exchangeCode: (code: string) => Promise<AuthenticationResponse>
}

type StoredOidcState = {
    nonce: string
    codeVerifier: string
    browserHash: string
}

type AuthorizeRedirectResult = {
    redirectUrl: string
    browserBinding: string
    isSecure: boolean
}

type HandleCallbackParams = {
    code: string | undefined
    state: string | undefined
    bindingCookie: string | undefined
}

type ExchangeTokenParams = {
    tenantId: string
    clientId: string
    clientSecret: string
    code: string
    redirectUri: string
    codeVerifier: string
}

type EntraJwk = {
    kty?: unknown
    use?: unknown
    kid?: unknown
    [key: string]: unknown
}

type EntraIdTokenClaims = {
    sub?: unknown
    tid?: unknown
    nonce?: unknown
    email?: unknown
    preferred_username?: unknown
    given_name?: unknown
    family_name?: unknown
    name?: unknown
}
