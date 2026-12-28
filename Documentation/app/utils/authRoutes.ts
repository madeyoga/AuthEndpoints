// The routes MapAuthEndpoints maps, for the landing page. Keep them in step with the snapshots in
// tests/AuthEndpoints.Tests/PublicApi/AuthEndpointsBuilderRouteTests.*.verified.txt and, for step-up,
// with content/4.modules/04.endpoints.md.
export type RouteCheck = 'user' | 'stepUp' | 'rateLimit' | 'csrf'

export interface AuthMethods {
  password: boolean
  passkeys: boolean
  email: boolean
  jwt: boolean
}

export interface AuthRoute {
  method: 'GET' | 'POST' | 'PATCH' | 'DELETE'
  path: string
  // The builder call that adds it. "login" and "logout" are the cookie session's own.
  from: 'base' | 'password' | 'login' | 'logout' | 'jwt' | 'passkeys' | 'email'
  checks: RouteCheck[]
}

export const authRoutes: AuthRoute[] = [
  { method: 'GET', path: '/auth/confirmEmail', from: 'base', checks: [] },
  { method: 'POST', path: '/auth/confirmIdentity', from: 'base', checks: ['user', 'rateLimit', 'csrf'] },
  { method: 'GET', path: '/auth/csrfToken', from: 'base', checks: [] },
  { method: 'POST', path: '/auth/logout', from: 'logout', checks: ['user', 'csrf'] },
  // A JWT session signs out with its refresh token, so the route takes anonymous requests.
  { method: 'POST', path: '/auth/logout', from: 'jwt', checks: ['csrf'] },
  { method: 'GET', path: '/auth/manage/2fa', from: 'base', checks: ['user'] },
  { method: 'POST', path: '/auth/manage/2fa', from: 'base', checks: ['user', 'stepUp', 'csrf'] },
  { method: 'POST', path: '/auth/manage/2fa/recovery', from: 'base', checks: ['user', 'rateLimit', 'csrf'] },
  { method: 'POST', path: '/auth/manage/2fa/recovery/complete', from: 'base', checks: ['user', 'rateLimit', 'csrf'] },
  { method: 'GET', path: '/auth/manage/authMethods', from: 'base', checks: ['user'] },
  { method: 'GET', path: '/auth/manage/info', from: 'base', checks: ['user'] },
  { method: 'POST', path: '/auth/manage/info', from: 'base', checks: ['user', 'stepUp', 'csrf'] },
  { method: 'DELETE', path: '/auth/manage/password', from: 'base', checks: ['user', 'stepUp', 'rateLimit', 'csrf'] },
  { method: 'POST', path: '/auth/manage/password', from: 'base', checks: ['user', 'stepUp', 'rateLimit', 'csrf'] },
  { method: 'POST', path: '/auth/resendConfirmationEmail', from: 'base', checks: ['user', 'rateLimit', 'csrf'] },
  { method: 'POST', path: '/auth/forgotPassword', from: 'password', checks: ['rateLimit'] },
  { method: 'POST', path: '/auth/register', from: 'password', checks: ['rateLimit'] },
  { method: 'POST', path: '/auth/resetPassword', from: 'password', checks: ['rateLimit'] },
  { method: 'POST', path: '/auth/login', from: 'login', checks: ['rateLimit'] },
  { method: 'POST', path: '/auth/create', from: 'jwt', checks: ['rateLimit'] },
  { method: 'POST', path: '/auth/refresh', from: 'jwt', checks: ['rateLimit', 'csrf'] },
  { method: 'GET', path: '/auth/verify', from: 'jwt', checks: ['user'] },
  { method: 'POST', path: '/auth/confirmIdentity/passkeyOptions', from: 'passkeys', checks: ['user', 'rateLimit', 'csrf'] },
  { method: 'GET', path: '/auth/passkeys/', from: 'passkeys', checks: ['user'] },
  { method: 'PATCH', path: '/auth/passkeys/', from: 'passkeys', checks: ['user', 'stepUp', 'csrf'] },
  { method: 'POST', path: '/auth/passkeys/', from: 'passkeys', checks: ['user', 'stepUp', 'rateLimit', 'csrf'] },
  { method: 'POST', path: '/auth/passkeys/creationOptions', from: 'passkeys', checks: ['user', 'stepUp', 'rateLimit', 'csrf'] },
  { method: 'POST', path: '/auth/passkeys/login', from: 'passkeys', checks: ['rateLimit', 'csrf'] },
  { method: 'POST', path: '/auth/passkeys/register', from: 'passkeys', checks: ['rateLimit', 'csrf'] },
  { method: 'POST', path: '/auth/passkeys/register/options', from: 'passkeys', checks: ['rateLimit', 'csrf'] },
  { method: 'POST', path: '/auth/passkeys/requestOptions', from: 'passkeys', checks: ['rateLimit', 'csrf'] },
  { method: 'DELETE', path: '/auth/passkeys/{id}', from: 'passkeys', checks: ['user', 'stepUp', 'csrf'] },
  { method: 'POST', path: '/auth/confirmIdentity/emailCode/send', from: 'email', checks: ['user', 'rateLimit', 'csrf'] },
  { method: 'POST', path: '/auth/emailCode/send', from: 'email', checks: ['rateLimit'] },
  { method: 'POST', path: '/auth/emailCode/verify', from: 'email', checks: ['rateLimit'] }
]

export function mappedRoutes(methods: AuthMethods): AuthRoute[] {
  return authRoutes.filter((route) => {
    switch (route.from) {
      case 'base': return true
      case 'logout': return !methods.jwt
      case 'login': return methods.password && !methods.jwt
      case 'jwt': return methods.jwt && (methods.password || route.path !== '/auth/create')
      default: return methods[route.from]
    }
  })
}
