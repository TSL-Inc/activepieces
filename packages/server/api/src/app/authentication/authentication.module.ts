import { FastifyPluginAsyncZod } from 'fastify-type-provider-zod'
import { authenticationController } from './authentication.controller'
import { entraOidcController } from './entra-oidc/entra-oidc.controller'

export const authenticationModule: FastifyPluginAsyncZod = async (app) => {
    await app.register(authenticationController, {
        prefix: '/v1/authentication',
    })
    await app.register(entraOidcController, {
        prefix: '/v1/authn/entra',
    })
}
