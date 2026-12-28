<script setup lang="ts">
const sessions = [
  {
    name: 'Cookie',
    use: 'A web app on the same site as its API',
    kept: 'An HttpOnly cookie that scripts can’t read',
    end: 'Signing out clears the cookie',
    to: '/guides/sign-in#sign-in-with-a-password-and-a-cookie'
  },
  {
    name: 'JWT',
    use: 'A browser app that calls a second API',
    kept: 'Access token in memory, refresh token in an HttpOnly cookie',
    end: 'Signing out revokes the refresh tokens. An access token works until it expires.',
    to: '/guides/sign-in#sign-in-with-a-password-and-a-jwt'
  },
  {
    name: 'Identity bearer',
    use: 'Mobile apps and other clients without cookies',
    kept: 'Both tokens in the response body',
    end: 'Signing out doesn’t revoke tokens. They work until they expire.',
    to: '/guides/sign-in#sign-in-with-a-password-and-identity-bearer-tokens'
  }
]
</script>

<template>
  <section class="lp lp-band">
    <h2>What the user holds after signing in</h2>
    <p class="lp-lead">
      You choose one session type when you map the endpoints. Signing out works differently for each one.
    </p>
    <table>
      <thead>
        <tr>
          <th scope="col">
            Session
          </th>
          <th scope="col">
            Good for
          </th>
          <th scope="col">
            Where it lives
          </th>
          <th scope="col">
            How it ends
          </th>
        </tr>
      </thead>
      <tbody>
        <tr
          v-for="session in sessions"
          :key="session.name"
        >
          <th scope="row">
            <NuxtLink
              :to="session.to"
              class="lp-link"
            >
              {{ session.name }}
            </NuxtLink>
          </th>
          <td>{{ session.use }}</td>
          <td>{{ session.kept }}</td>
          <td>{{ session.end }}</td>
        </tr>
      </tbody>
    </table>
  </section>
</template>

<style scoped>
table { margin-top: 36px }
td, th { width: 28%; padding-right: 30px }
th:first-child { width: 16% }

@media (max-width: 640px) {
  thead { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%) }
  tbody tr { display: block; padding: 14px 0 }
  tbody tr :is(td, th) { display: block; width: auto; padding: 2px 0 }
  tbody th { font-size: 1.3125rem }
}
</style>
