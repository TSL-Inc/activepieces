import { ActivepiecesError, ErrorCode, isNil } from '@activepieces/core-utils'
import { FastifyPluginAsyncZod } from 'fastify-type-provider-zod'
import { z } from 'zod'
import { securityAccess } from '../../core/security/authorization/fastify-security'
import { authnRateLimit } from '../../core/security/rate-limit'
import { system } from '../../helper/system/system'
import { AppSystemProp } from '../../helper/system/system-props'
import { entraOidcService } from './entra-oidc.service'

const BINDING_COOKIE_NAME = 'ap_entra_binding'
const BINDING_COOKIE_PATH = '/api/v1/authn/entra'
const BINDING_COOKIE_MAX_AGE_SECONDS = 600

export const entraOidcController: FastifyPluginAsyncZod = async (app) => {
    app.get('/authorize', AuthorizeRequestOptions, async (request, reply) => {
        const { redirectUrl, browserBinding, isSecure } = await entraOidcService(request.log).createAuthorizeRedirect()
        void reply.header('Set-Cookie', formatBindingCookie(browserBinding, BINDING_COOKIE_MAX_AGE_SECONDS, isSecure))
        return reply.redirect(redirectUrl)
    })

    app.get('/callback', CallbackRequestOptions, async (request, reply) => {
        const isSecure = system.get(AppSystemProp.FRONTEND_URL)?.startsWith('https://') ?? false
        try {
            if (!isNil(request.query.error)) {
                throw new ActivepiecesError({
                    code: ErrorCode.AUTHORIZATION,
                    params: {
                        message: request.query.error_description ?? request.query.error,
                    },
                })
            }
            const bindingCookie = parseCookie(request.headers.cookie, BINDING_COOKIE_NAME)
            const redirectUrl = await entraOidcService(request.log).handleCallback({
                code: request.query.code,
                state: request.query.state,
                bindingCookie: bindingCookie ?? undefined,
            })
            void reply.header('Set-Cookie', formatBindingCookie('', 0, isSecure))
            return await reply.redirect(redirectUrl)
        }
        catch (error) {
            void reply.header('Set-Cookie', formatBindingCookie('', 0, isSecure))
            throw error
        }
    })

    app.post('/exchange', ExchangeRequestOptions, async (request) => {
        return entraOidcService(request.log).exchangeCode(request.body.code)
    })
}

function formatBindingCookie(value: string, maxAgeSeconds: number, isSecure: boolean): string {
    const parts = [
        `${BINDING_COOKIE_NAME}=${encodeURIComponent(value)}`,
        'HttpOnly',
        'SameSite=Lax',
        `Path=${BINDING_COOKIE_PATH}`,
        `Max-Age=${maxAgeSeconds}`,
    ]
    if (isSecure) {
        parts.push('Secure')
    }
    return parts.join('; ')
}

function parseCookie(cookieHeader: string | undefined, name: string): string | null {
    if (isNil(cookieHeader) || cookieHeader.length === 0) {
        return null
    }
    const pairs = cookieHeader.split(';')
    for (const pair of pairs) {
        const eqIndex = pair.indexOf('=')
        if (eqIndex <= 0) {
            continue
        }
        const key = pair.slice(0, eqIndex).trim()
        if (key === name) {
            try {
                return decodeURIComponent(pair.slice(eqIndex + 1).trim())
            }
            catch {
                return null
            }
        }
    }
    return null
}

const AuthorizeRequestOptions = {
    config: {
        security: securityAccess.public(),
        rateLimit: authnRateLimit,
    },
}

const CallbackQuerySchema = z.object({
    code: z.string().optional(),
    state: z.string().optional(),
    error: z.string().optional(),
    error_description: z.string().optional(),
})

const CallbackRequestOptions = {
    config: {
        security: securityAccess.public(),
        rateLimit: authnRateLimit,
    },
    schema: {
        querystring: CallbackQuerySchema,
    },
}

const ExchangeBodySchema = z.object({
    code: z.string().min(32).max(128),
})

const ExchangeRequestOptions = {
    config: {
        security: securityAccess.public(),
        rateLimit: authnRateLimit,
    },
    schema: {
        body: ExchangeBodySchema,
    },
}
