import { DOCS_BASE_PATH, toContentPath, withNavTrailingSlash } from './site'

/**
 * Docs versions on this domain. Each one is its own static site: 5.x is built from main at the root, and 4.x from
 * release/4.4 under /v4. .github/workflows/docs.yml puts both in one Pages deployment.
 * Keep this file and AppVersionMenu.vue the same on both branches.
 */
export interface DocsVersion {
  label: string
  description: string
  basePath: string
}

export const DOCS_VERSIONS: readonly DocsVersion[] = [
  { label: 'v5.x', description: 'Current version', basePath: '' },
  { label: 'v4.x', description: 'Security fixes only', basePath: '/v4' }
]

export const CURRENT_DOCS_VERSION = DOCS_VERSIONS.find(version => version.basePath === DOCS_BASE_PATH) ?? DOCS_VERSIONS[0]!

/** Pages on the 4.x site. 4.x gets no new pages, so this list does not change when 5.x adds or moves one. */
const V4_PATHS: ReadonlySet<string> = new Set([
  '/',
  '/changelog',
  '/concepts/compare',
  '/concepts/faq',
  '/concepts/production',
  '/concepts/security-model',
  '/getting-started',
  '/getting-started/ai-agents',
  '/getting-started/browser-clients',
  '/getting-started/choose-a-sign-in-stack',
  '/getting-started/installation',
  '/getting-started/quick-start',
  '/getting-started/upgrading-to-4',
  '/guides',
  '/guides/active-sessions',
  '/guides/email-code',
  '/guides/internal-app',
  '/guides/link-external-accounts',
  '/guides/manage-account',
  '/guides/manage-passkeys',
  '/guides/mcp-server-oauth',
  '/guides/oauth-grant-context',
  '/guides/registration',
  '/guides/reset-password',
  '/guides/sign-in',
  '/guides/sign-out',
  '/guides/step-up',
  '/guides/two-factor',
  '/modules/callers',
  '/modules/composition',
  '/modules/configuration',
  '/modules/csrf',
  '/modules/email-code',
  '/modules/endpoints',
  '/modules/errors',
  '/modules/external-oauth',
  '/modules/identity-management',
  '/modules/jwt',
  '/modules/openiddict',
  '/modules/passkeys',
  '/modules/password-auth',
  '/modules/rate-limits',
  '/modules/reauth',
  '/modules/cookie-auth'
])

/** 5.x pages whose content is at another path in 4.x. */
const V4_EQUIVALENTS: Readonly<Record<string, string>> = {
  '/modules/add-auth-endpoints': '/modules/password-auth',
  '/modules/sessions': '/modules/cookie-auth',
  '/upgrade/to-4': '/getting-started/upgrading-to-4'
}

/**
 * Root-relative URL of the same page in another version. A 5.x page that 4.x does not have goes to the 4.x home page.
 * Every 4.x path works on 5.x, because shared/redirects.ts there covers the pages that moved.
 */
export function docsVersionHref(version: DocsVersion, routePath: string): string {
  let path = toContentPath(routePath)
  if (version.basePath === '/v4') {
    path = V4_EQUIVALENTS[path] ?? path
    if (!V4_PATHS.has(path)) {
      path = '/'
    }
  }
  return `${version.basePath}${withNavTrailingSlash(path)}`
}
