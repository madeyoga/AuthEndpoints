<script setup lang="ts">
type Control = 'login' | 'passkey' | 'code' | 'register' | 'forgot'

// The controls on the sample form and the requests each one sends.
const calls: { control: Control, side: 'left' | 'right', label: string, drop: number, paths: string[] }[] = [
  { control: 'login', side: 'left', label: 'Sign in', drop: -70, paths: ['/auth/login'] },
  { control: 'passkey', side: 'right', label: 'Use a passkey', drop: -110, paths: ['/auth/passkeys/requestOptions', '/auth/passkeys/login'] },
  { control: 'code', side: 'right', label: 'Email me a code', drop: 0, paths: ['/auth/emailCode/send', '/auth/emailCode/verify'] },
  { control: 'register', side: 'left', label: 'Create account', drop: 24, paths: ['/auth/register'] },
  { control: 'forgot', side: 'right', label: 'Forgot password', drop: 88, paths: ['/auth/forgotPassword', '/auth/resetPassword'] }
]

const { signIn } = useLandingDemo()

const hold = ref<HTMLElement>()
const stage = ref<HTMLElement>()
const wall = ref<HTMLElement>()
const form = ref<HTMLElement>()
const wires = ref<{ d: string, x: number, y: number }[]>([])
const places = ref<Partial<Record<Control, Record<string, string>>>>({})

let stacked: MediaQueryList | undefined
let still: MediaQueryList | undefined
let observer: ResizeObserver | undefined

// Runs a line from each control to its label, wherever the form ended up.
function wire() {
  if (!stage.value || !form.value) {
    return
  }
  if (stacked?.matches) {
    places.value = {}
    wires.value = []
    return
  }

  const box = stage.value.getBoundingClientRect()
  const card = form.value.getBoundingClientRect()
  const nextPlaces: typeof places.value = {}

  wires.value = calls.map(({ control, side, drop }) => {
    const button = form.value!.querySelector(`[data-control=${control}]`)!.getBoundingClientRect()
    const left = side === 'left'
    const room = left ? card.left - box.left : box.right - card.right
    const gap = Math.min(170, room * 0.24)
    const y = button.top + button.height / 2 - box.top
    const end = y + drop
    const x = left ? button.left - box.left + 12 : button.right - box.left - 12
    const edge = (left ? card.left : card.right) - box.left
    const out = left ? -1 : 1
    const stop = edge + gap * out

    nextPlaces[control] = left
      ? { top: `${end - 12}px`, right: `${box.width - stop + 14}px` }
      : { top: `${end - 12}px`, left: `${stop + 14}px` }

    return { d: `M${x} ${y} H${edge + 26 * out} L${stop - 24 * out} ${end} H${stop}`, x, y }
  })
  places.value = nextPlaces
}

// Cuts a window in the wall. It starts hidden behind the form and grows to the whole stage.
function open() {
  if (!hold.value || !stage.value || !form.value || !wall.value) {
    return
  }
  if (stacked?.matches) {
    wall.value.style.clipPath = ''
    wall.value.style.pointerEvents = ''
    return
  }

  const box = stage.value.getBoundingClientRect()
  const card = form.value.getBoundingClientRect()
  const top = Number.parseFloat(getComputedStyle(stage.value).top) || 0
  const scrolled = top - hold.value.getBoundingClientRect().top
  const raw = Math.min(1, Math.max(0, scrolled / ((hold.value.offsetHeight - box.height) * 0.72)))
  const p = still?.matches ? (raw > 0.35 ? 1 : 0) : raw * raw * (3 - 2 * raw)
  const mix = (from: number, to: number) => from + (to - from) * p

  const l = mix(card.left - box.left + 20, -2)
  const r = mix(card.right - box.left - 20, box.width + 2)
  const t = mix(card.top - box.top + 20, -2)
  const b = mix(card.bottom - box.top - 20, box.height + 2)
  wall.value.style.clipPath = `polygon(evenodd, 0 0, 100% 0, 100% 100%, 0 100%, 0 0, ${l}px ${t}px, ${r}px ${t}px, ${r}px ${b}px, ${l}px ${b}px, ${l}px ${t}px)`
  wall.value.style.pointerEvents = p === 1 ? 'none' : ''
}

function layout() {
  wire()
  open()
}

// Tabbing back to the wall's link must bring the wall back too.
function showWall(event: FocusEvent) {
  if ((event.target as Element).matches(':focus-visible') && !stacked?.matches && hold.value && hold.value.getBoundingClientRect().top < 0) {
    window.scrollTo({ top: 0 })
  }
}

function tryControl(control: Control) {
  signIn.value = {
    method: control === 'passkey' ? 'passkey' : control === 'code' ? 'code' : 'password',
    outcome: 'right'
  }
  document.getElementById('try-it')?.scrollIntoView({ behavior: still?.matches ? 'auto' : 'smooth' })
}

onMounted(() => {
  stacked = window.matchMedia('(max-width: 1000px)')
  still = window.matchMedia('(prefers-reduced-motion: reduce)')
  observer = new ResizeObserver(layout)
  observer.observe(stage.value!)
  observer.observe(form.value!)
  window.addEventListener('scroll', open, { passive: true })
  still.addEventListener('change', open)
  layout()
})

onBeforeUnmount(() => {
  observer?.disconnect()
  window.removeEventListener('scroll', open)
  still?.removeEventListener('change', open)
})
</script>

<template>
  <section
    ref="hold"
    class="lp hero"
  >
    <div
      ref="stage"
      class="stage"
    >
      <div class="calls">
        <h2>Every control has an endpoint behind it</h2>
        <svg aria-hidden="true">
          <template
            v-for="line in wires"
            :key="line.d"
          >
            <path :d="line.d" />
            <circle
              :cx="line.x"
              :cy="line.y"
              r="4"
            />
          </template>
        </svg>
        <div
          v-for="call in calls"
          :key="call.control"
          class="call"
          :class="call.side"
          :style="places[call.control]"
        >
          {{ call.label }}
          <code
            v-for="path in call.paths"
            :key="path"
          >POST {{ path }}</code>
        </div>
      </div>

      <div
        ref="wall"
        class="wall"
        @focusin="showWall"
      >
        <h1>The endpoints behind your sign-in form</h1>
        <p>For ASP.NET Core Identity. You keep your own form, users and database.</p>
        <NuxtLink
          to="/getting-started/quick-start"
          class="lp-go"
        >
          Open quick start
        </NuxtLink>
      </div>

      <div class="seat">
        <div
          ref="form"
          class="lp-form"
          role="group"
          aria-label="Sample sign-in form"
        >
          <h3>Sign in</h3>
          <label>Email<input
            value="ada@example.com"
            readonly
          ></label>
          <label>Password<input
            value="•••••••••••••"
            readonly
          ></label>
          <button
            type="button"
            class="main"
            data-control="login"
            @click="tryControl('login')"
          >
            Sign in
          </button>
          <button
            type="button"
            class="alt"
            data-control="passkey"
            @click="tryControl('passkey')"
          >
            Use a passkey
          </button>
          <button
            type="button"
            class="alt"
            data-control="code"
            @click="tryControl('code')"
          >
            Email me a code
          </button>
          <div class="low">
            <NuxtLink
              to="/guides/registration"
              data-control="register"
            >
              Create account
            </NuxtLink>
            <NuxtLink
              to="/guides/reset-password"
              data-control="forgot"
            >
              Forgot password
            </NuxtLink>
          </div>
        </div>
      </div>
    </div>
  </section>
</template>

<style scoped>
.hero { position: relative; height: 230svh; padding: 0 }

.stage {
  position: sticky;
  top: var(--ui-header-height);
  height: calc(100svh - var(--ui-header-height));
  min-height: 600px;
  overflow: hidden;
}

.wall {
  position: absolute;
  inset: 0;
  display: grid;
  grid-template: ". . ." 1fr "title . ." auto "context . action" auto / 1.2fr 400px 1fr;
  gap: 14px 24px;
  padding: clamp(24px, 5vh, 64px) var(--lp-side);
  background: var(--lp-wall);
  color: var(--lp-on-wall);
}

.wall h1 { grid-area: title; max-width: 6.4em; font-size: clamp(2.5rem, 5.3vw, 5.75rem) }
.wall p { grid-area: context; max-width: 25em; min-height: 3.1em; font-size: clamp(1.125rem, 1.5vw, 1.5rem); line-height: 1.4 }
.wall .lp-go { grid-area: action; place-self: end; background: var(--lp-on-wall); color: #08312c }
.wall .lp-go:focus-visible { text-decoration-color: #08312c }

.seat { position: absolute; z-index: 2; top: 48%; left: 50%; width: 400px; translate: -44% -50% }
.low a { padding: 5px 0; color: #00655a; font-weight: 560; text-decoration: underline; text-underline-offset: 3px }

.calls h2 { position: absolute; top: 24px; left: var(--lp-side); max-width: 9em; font-size: clamp(1.875rem, 3vw, 3rem) }
.calls svg { position: absolute; inset: 0; width: 100%; height: 100% }
.calls path { fill: none; stroke: var(--lp-yes); stroke-width: 1.5 }
.calls circle { fill: var(--lp-ground); stroke: var(--lp-yes); stroke-width: 2 }
.call { position: absolute; max-width: 330px; line-height: 1.35 }
.call code { display: block; color: var(--lp-yes); font-size: 0.96875rem; overflow-wrap: anywhere }
.call.left { text-align: right }

@media (max-width: 1400px) { .call code { font-size: 0.84375rem } }

@media (max-width: 1240px) {
  .calls h2 { display: none }
  .wall { grid-template: ". ." 1fr "title title" auto "context action" auto / 1fr auto }
  .wall h1 { max-width: none; font-size: clamp(2.125rem, 6vw, 3.875rem) }
  .stage { min-height: 690px }
  .seat { top: 24px; translate: -50% 0 }
}

@media (max-width: 1080px) {
  .call { max-width: 222px; font-size: 1rem }
  .call code { font-size: 0.78125rem }
}

@media (max-width: 1000px) {
  .hero { height: auto }
  .stage { position: relative; top: 0; display: flex; flex-direction: column; height: auto; min-height: 0; overflow: visible }
  .wall { position: static; grid-template: "title" auto "context" auto "action" auto / minmax(0, 1fr); padding: 484px var(--lp-side) 34px }
  .wall h1 { font-size: min(11.4vw, 72px) }
  .wall p { min-height: 0 }
  .wall .lp-go { place-self: start; margin-top: 6px }
  .seat { width: calc(100% - 2 * var(--lp-gutter)); max-width: 400px }
  .seat .lp-form { padding: 20px 20px 16px; box-shadow: 0 8px 18px -8px #0008 }
  .seat h3 { margin-bottom: 8px; font-size: 1.5rem }
  .calls { order: 2; display: grid; gap: 15px; padding: 50px var(--lp-side) }
  .calls h2 { position: static; display: block; margin-bottom: 8px; font-size: 2.25rem }
  .calls svg { display: none }
  .call, .call.left { position: static; max-width: none; font-size: 1.0625rem; text-align: left }
  .call code { font-size: 0.9375rem }
}
</style>
