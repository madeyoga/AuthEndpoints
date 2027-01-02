// https://nuxt.com/docs/api/configuration/nuxt-config
import rehypeOwnPropertyLinks from './rehype/own-property-links'
import { assertMetaDescriptions } from './shared/assert-meta-descriptions'
import { DOCS_BASE_PATH, DOCS_SITE_URL, isOwnPropertyHref } from './shared/site'
import { DOCS_REDIRECTS } from './shared/redirects'

export default defineNuxtConfig({
  modules: [
    '@nuxt/eslint',
    '@nuxt/image',
    '@nuxt/ui',
    '@nuxt/content',
    'nuxt-og-image',
    'nuxt-llms',
    '@nuxtjs/mcp-toolkit'
  ],

  devtools: {
    enabled: true
  },

  app: {
    baseURL: process.env.NUXT_APP_BASE_URL || `${DOCS_BASE_PATH}/`
  },

  css: ['~/assets/css/main.css'],

  site: {
    url: 'https://authendpoints.harten.id',
    name: 'AuthEndpoints',
    trailingSlash: true,
    indexable: true
  },

  content: {
    build: {
      markdown: {
        toc: {
          searchDepth: 1
        },
        highlight: {
          // Defaults are json/js/ts/html/css/vue/shell/mdc/md/yaml only.
          // bash works via the shell grammar; csharp must be loaded explicitly.
          langs: [
            'json',
            // 'js',
            // 'ts',
            // 'html',
            // 'css',
            // 'vue',
            // 'shell',
            // 'mdc',
            // 'md',
            // 'yaml',
            'bash',
            'csharp',
            'cs'
          ]
        },
        rehypePlugins: {
          'rehype-external-links': {
            options: {
              rel(node: { properties?: { href?: unknown } }) {
                const href = typeof node.properties?.href === 'string' ? node.properties.href : ''
                if (isOwnPropertyHref(href)) {
                  return []
                }
                return ['nofollow']
              }
            }
          },
          'rehype-own-property-links': {
            instance: rehypeOwnPropertyLinks
          }
        }
      }
    },
    experimental: {
      sqliteConnector: 'native'
    }
  },

  routeRules: {
    '/sitemap.xml': { prerender: true }
  },

  experimental: {
    asyncContext: true,
    defaults: {
      nuxtLink: {
        trailingSlash: 'append'
      }
    }
  },

  compatibilityDate: '2026-06-30',

  nitro: {
    preset: 'github-pages',
    prerender: {
      routes: [
        '/',
        '/changelog',
        '/sitemap.xml',
        '/404',
        // Moved pages: each emits a meta-refresh stub (shared/redirects.ts).
        ...Object.keys(DOCS_REDIRECTS)
      ],
      crawlLinks: true
    }
  },

  hooks: {
    'nitro:init'(nitro) {
      nitro.hooks.hook('prerender:done', async () => {
        const { copyFile, rm } = await import('node:fs/promises')
        const { join } = await import('node:path')
        const publicDir = nitro.options.output.publicDir
        // github-pages emits an empty SPA 404.html; replace it with the prerendered error page
        // and drop /404/ so that path is also a real HTTP 404 on Pages.
        await copyFile(join(publicDir, '404/index.html'), join(publicDir, '404.html'))
        await rm(join(publicDir, '404'), { recursive: true, force: true })
        await assertMetaDescriptions(publicDir)
      })
    }
  },

  eslint: {
    config: {
      stylistic: {
        commaDangle: 'never',
        braceStyle: '1tbs'
      }
    }
  },

  llms: {
    domain: DOCS_SITE_URL,
    title: 'AuthEndpoints',
    description: 'Sign-up and sign-in endpoints for ASP.NET Core Identity: passwords, passkeys, emailed codes, GitHub and Google, two-factor codes, cookies, and tokens.',
    full: {
      title: 'AuthEndpoints - Full Documentation',
      description: 'Complete documentation for AuthEndpoints: get started, guides, composable endpoints, reference, and concepts.'
    },
    sections: [
      {
        title: 'Get started',
        contentCollection: 'docs',
        contentFilters: [
          { field: 'path', operator: 'LIKE', value: '/getting-started%' }
        ]
      },
      {
        title: 'Guides',
        contentCollection: 'docs',
        contentFilters: [
          { field: 'path', operator: 'LIKE', value: '/guides%' }
        ]
      },
      {
        title: 'Composable endpoints',
        contentCollection: 'docs',
        contentFilters: [
          { field: 'path', operator: 'LIKE', value: '/composables%' }
        ]
      },
      {
        title: 'Reference',
        contentCollection: 'docs',
        contentFilters: [
          { field: 'path', operator: 'LIKE', value: '/modules%' }
        ]
      },
      {
        title: 'Concepts',
        contentCollection: 'docs',
        contentFilters: [
          { field: 'path', operator: 'LIKE', value: '/concepts%' }
        ]
      },
      {
        title: 'Changelog',
        contentCollection: 'versions',
        contentFilters: []
      }
    ]
  },

  mcp: {
    name: 'AuthEndpoints docs'
  },

  ogImage: {
    zeroRuntime: true
  }
})
