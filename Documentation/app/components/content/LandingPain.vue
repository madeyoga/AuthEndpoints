<script setup lang="ts">
defineProps<{
  src: string
  poster: string
}>()

const reduceMotion = ref(false)
const playing = ref(false)
const video = ref<HTMLVideoElement | null>(null)

let motionQuery: MediaQueryList | undefined

async function syncMotion() {
  const reduce = motionQuery?.matches === true
  reduceMotion.value = reduce
  await nextTick()
  const player = video.value
  if (!player) {
    return
  }

  if (reduce) {
    if (playing.value) {
      return
    }
    player.pause()
    player.load()
    return
  }

  playing.value = false
  player.muted = true
  void player.play()
}

function onMotionChange() {
  void syncMotion()
}

onMounted(() => {
  motionQuery = window.matchMedia('(prefers-reduced-motion: reduce)')
  motionQuery.addEventListener('change', onMotionChange)
  void syncMotion()
})

onBeforeUnmount(() => {
  motionQuery?.removeEventListener('change', onMotionChange)
})

async function play() {
  const player = video.value
  if (!player) {
    return
  }

  player.muted = true
  try {
    await player.play()
    playing.value = true
    await nextTick()
    player.focus()
  } catch {
    playing.value = false
  }
}

const calls = [
  'AddAuthentication()',
  'AddCookie()',
  'AddJwtBearer()',
  'AddAuthorization()',
  'UseAuthentication()',
  'UseAuthorization()'
]

const ghosts = [
  { text: 'AddAuthentication()', class: 'left-[4%] top-[9%] -rotate-6 text-sm' },
  { text: 'AddCookie()', class: 'left-[4%] top-[20%] rotate-2 text-sm hidden lg:block' },
  { text: 'AddJwtBearer()', class: 'right-[3%] top-[20%] rotate-3 text-sm hidden lg:block' },
  { text: 'AddAuthorization()', class: 'left-[4%] bottom-[9%] -rotate-2 text-sm' },
  { text: 'UseAuthentication()', class: 'right-[3%] top-[9%] -rotate-3 text-sm' },
  { text: 'UseAuthorization()', class: 'right-[4%] bottom-[9%] rotate-2 text-sm' }
]

const asides = [
  { text: 'JWT in localStorage?', class: 'left-[8%] bottom-[22%] -rotate-2 hidden xl:block' },
  { text: 'Or in a cookie?', class: 'right-[8%] bottom-[22%] rotate-1 hidden xl:block' }
]
</script>

<template>
  <UPageSection
    id="confused-by-auth"
    class="scroll-mt-24 overflow-hidden dark:bg-zinc-950"
    :ui="{
      container: 'relative z-10 py-16 sm:py-20 lg:py-24',
      leading: 'mb-4 justify-center sm:hidden',
      title: 'text-balance',
      description: 'mx-auto max-w-3xl text-pretty'
    }"
  >
    <template #top>
      <div
        class="pointer-events-none absolute inset-0"
        style="background: radial-gradient(ellipse 78% 58% at 50% 42%, color-mix(in oklab, var(--ui-primary) 18%, transparent), transparent 72%);"
        aria-hidden="true"
      />
      <div
        class="pointer-events-none absolute inset-0 hidden overflow-hidden sm:block"
        style="mask-image: radial-gradient(ellipse 72% 68% at 50% 50%, transparent 0%, transparent 58%, #000 100%);"
        aria-hidden="true"
      >
        <p
          v-for="ghost in ghosts"
          :key="ghost.text"
          class="absolute font-mono whitespace-nowrap text-muted/80 select-none dark:text-zinc-400/60"
          :class="ghost.class"
        >
          {{ ghost.text }}
        </p>
        <p
          v-for="aside in asides"
          :key="aside.text"
          class="absolute font-sans text-sm italic whitespace-nowrap text-muted/90 select-none dark:text-muted/70"
          :class="aside.class"
        >
          {{ aside.text }}
        </p>
      </div>
    </template>

    <template #leading>
      <div
        class="flex max-w-lg flex-wrap justify-center gap-x-3 gap-y-1 text-center font-mono text-xs text-dimmed"
        aria-hidden="true"
      >
        <span
          v-for="call in calls"
          :key="call"
        >
          {{ call }}
        </span>
        <span class="font-sans italic">JWT in localStorage?</span>
        <span class="font-sans italic">Or in a cookie?</span>
      </div>
    </template>

    <template #title>
      Confused by <span class="text-primary">ASP.NET&nbsp;Core&nbsp;auth?</span>
    </template>

    <template #description>
      Cookies or tokens, where the JWT lives, which middleware runs first. Every hand-written auth API answers these again, and every answer is a chance for a bug. AuthEndpoints answers them once, in shared code with its own tests.
    </template>
    <template #body>
      <div class="relative mx-auto aspect-video w-full max-w-4xl overflow-hidden rounded-lg bg-elevated ring ring-default">
        <video
          ref="video"
          class="size-full object-contain"
          :src="src"
          :poster="poster"
          width="1920"
          height="1080"
          :autoplay="!reduceMotion"
          muted
          loop
          playsinline
          preload="metadata"
          :controls="reduceMotion && playing"
          aria-label="AuthEndpoints intro"
        />

        <button
          v-if="reduceMotion && !playing"
          type="button"
          class="group absolute inset-0 cursor-pointer rounded-[inherit] border-0 bg-transparent p-0 focus-visible:outline-3 focus-visible:outline-offset-2 focus-visible:outline-primary"
          aria-label="Play video: AuthEndpoints intro"
          @click="play"
        >
          <span
            class="pointer-events-none absolute bottom-1 left-2 flex size-11 items-center justify-center rounded-full bg-primary text-inverted shadow-lg transition-transform group-hover:scale-105 motion-reduce:transition-none motion-reduce:group-hover:scale-100 sm:bottom-5 sm:left-5 sm:size-14"
            aria-hidden="true"
          >
            <UIcon
              name="i-lucide-play"
              class="ms-0.5 size-5 sm:size-7"
            />
          </span>
        </button>
      </div>
    </template>
  </UPageSection>
</template>
