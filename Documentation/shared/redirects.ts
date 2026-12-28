/**
 * Pages that moved in the docs restructure. Keys are old content paths (no trailing slash).
 * Values are new content paths, optionally with a #fragment.
 *
 * GitHub Pages has no server redirects and Nitro prerender skips 3xx responses, so each old
 * path is prerendered as a small page with a meta refresh (see app/pages/[...slug].vue).
 * nuxt.config.ts adds every key to nitro.prerender.routes.
 */
export const DOCS_REDIRECTS: Readonly<Record<string, string>> = {
  '/examples': '/guides',
  '/examples/register-confirmed-account': '/guides/registration',
  '/examples/passkey-sign-in': '/guides/sign-in#sign-in-with-a-passkey',
  '/examples/two-factor': '/guides/two-factor',
  '/examples/reset-forgotten-password': '/guides/reset-password',
  '/examples/reauth': '/guides/step-up',
  '/getting-started/production': '/concepts/production',
  '/getting-started/configuration': '/modules/configuration',
  '/getting-started/compare': '/concepts/compare',
  '/getting-started/stock-identity-vs-authendpoints': '/concepts/compare#shared-routes-side-by-side',
  '/getting-started/faq': '/concepts/faq',
  '/getting-started/password-auth': '/modules/add-auth-endpoints',
  '/modules/password-auth': '/modules/add-auth-endpoints',
  '/getting-started/compatibility-facade': '/upgrade/to-5#the-3x-facade-is-removed',
  '/guides/ai-agents': '/getting-started/ai-agents',
  '/guides/upgrading-to-4': '/upgrade/to-4',
  '/guides/browser-clients': '/getting-started/browser-clients',
  '/guides/production': '/concepts/production',
  '/composables/requirements': '/modules/composition#follow-the-composition-rules',
  '/composables/recipes': '/modules/composition#copy-a-host',
  '/composables/composition': '/modules/composition',
  '/modules/sign-in-completer': '/concepts/security-model#sign-in-completers-write-the-session',
  '/modules/enumeration': '/concepts/security-model#responses-do-not-reveal-which-accounts-exist',
  '/concepts/stock-identity-vs-authendpoints': '/concepts/compare#shared-routes-side-by-side',
  '/concepts/mapidentityapi-alternative': '/concepts/compare#what-mapidentityapi-maps',
  '/composables': '/modules/composition',
  '/modules/cookie-auth': '/modules/sessions#cookie-session',
  '/modules/bearer-auth': '/modules/sessions#identity-bearer-session',
  '/getting-started/upgrading-to-5': '/upgrade/to-5',
  '/getting-started/upgrading-to-4': '/upgrade/to-4'
}

/** Returns the new path for a moved page, or undefined. Accepts a content path or a route path. */
export function findDocsRedirect(contentPath: string): string | undefined {
  return DOCS_REDIRECTS[contentPath]
}
