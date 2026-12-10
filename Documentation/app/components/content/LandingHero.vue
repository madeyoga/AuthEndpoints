<template>
  <UPageHero
    class="dark:bg-gradient-to-b from-zinc-900 to-zinc-950"
    orientation="vertical"
    :ui="{
      container: 'pt-14 pb-8 sm:pt-16 sm:pb-10 lg:pt-20 lg:pb-10',
      headline: 'flex',
      title: 'mx-auto max-w-4xl text-balance text-4xl sm:text-5xl lg:text-6xl',
      description: 'mx-auto max-w-3xl text-pretty'
    }"
  >
    <template #top>
      <HeroBackground />
    </template>

    <template #headline>
      <NuxtLink
        to="/changelog/"
        class="group inline-flex items-center gap-2 rounded-full bg-primary/10 py-1 ps-1 pe-3 text-sm text-highlighted ring ring-primary/30 transition-colors hover:bg-primary/15 focus-visible:outline-3 focus-visible:outline-offset-2 focus-visible:outline-primary"
      >
        <span class="rounded-full bg-primary px-2 py-0.5 text-xs font-semibold text-inverted">5.0</span>
        <span>One builder, pluggable storage, Native AOT</span>
        <UIcon
          name="i-lucide-arrow-right"
          class="size-4 text-primary transition-transform group-hover:translate-x-0.5 motion-reduce:transition-none"
          aria-hidden="true"
        />
      </NuxtLink>
    </template>

    <template #title>
      Sign-up and sign-in for ASP.NET&nbsp;Core, <span class="text-primary">without writing the endpoints</span>
    </template>

    <template #description>
      AuthEndpoints maps passwords, passkeys, emailed codes, GitHub and Google, two-factor, and step-up onto your ASP.NET Core Identity users, with CSRF checks, rate limits, and lockout built in. Add the OAuth server package and AI agents can act for those users too.
    </template>

    <template #footer>
      <div class="flex flex-wrap justify-center gap-x-6 gap-y-3">
        <UButton
          to="/getting-started/quick-start"
          size="xl"
          trailing-icon="i-lucide-arrow-right"
        >
          Quick start
        </UButton>
        <UButton
          icon="i-simple-icons-github"
          color="neutral"
          variant="outline"
          size="xl"
          to="https://github.com/madeyoga/AuthEndpoints"
          target="_blank"
        >
          GitHub
        </UButton>
      </div>

      <p class="mx-auto mt-4 max-w-xl text-sm text-balance text-muted">
        40k+ NuGet downloads · Free and MIT licensed · .NET 10 · Runs in your app, on your database
      </p>
    </template>
  </UPageHero>
</template>
