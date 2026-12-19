'use strict'

const fastify = require('fastify')({ logger: { level: 'trace' } })

// const oauthPlugin = require('@fastify/oauth2')
const oauthPlugin = require('..')

fastify.register(oauthPlugin, {
  name: 'telegramOAuth2',
  scope: [
    'openid',
    'profile'
  ],
  credentials: {
    client: {
      id: '<CLIENT_ID>',
      secret: '<CLIENT_SECRET>'
    },
    auth: oauthPlugin.TELEGRAM_CONFIGURATION
  },
  startRedirectPath: '/login/telegram',
  callbackUri: 'http://localhost:3000/login/telegram/callback'
})

fastify.get('/login/telegram/callback', async function (request, reply) {
  const { token } = await this.telegramOAuth2.getAccessTokenFromAuthorizationCodeFlow(
    request,
    reply
  )

  reply.send({ access_token: token.access_token })
})

fastify.listen({ port: 3000 })
