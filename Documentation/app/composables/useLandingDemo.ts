export type SignInMethod = 'password' | 'passkey' | 'code'
export type SignInOutcome = 'right' | 'wrong' | 'unknown' | 'two' | 'many'

/** State shared by the landing sections: the form in the hero, the live sample, the route list, and the code. */
export function useLandingDemo() {
  const methods = useState<AuthMethods>('landing-methods', () => ({ password: true, passkeys: true, email: false, jwt: false }))
  const signIn = useState<{ method: SignInMethod, outcome: SignInOutcome }>('landing-sign-in', () => ({ method: 'password', outcome: 'wrong' }))

  return { methods, signIn }
}
