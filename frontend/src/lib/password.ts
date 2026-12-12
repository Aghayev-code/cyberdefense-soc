/** Mirrors the backend policy for live feedback. The backend remains the authority. */
export interface PolicyRule {
  id: string
  label: string
  test: (pw: string, username?: string) => boolean
}

export const PASSWORD_RULES: PolicyRule[] = [
  { id: 'length', label: 'At least 12 characters', test: (pw) => pw.length >= 12 && pw.length <= 128 },
  { id: 'lower', label: 'A lowercase letter', test: (pw) => /[a-z]/.test(pw) },
  { id: 'upper', label: 'An uppercase letter', test: (pw) => /[A-Z]/.test(pw) },
  { id: 'digit', label: 'A digit', test: (pw) => /\d/.test(pw) },
  { id: 'special', label: 'A special character', test: (pw) => /[^A-Za-z0-9]/.test(pw) },
  {
    id: 'username',
    label: 'Does not contain your username',
    test: (pw, username) => !username || !pw.toLowerCase().includes(username.toLowerCase()),
  },
]

export function passwordMeetsPolicy(pw: string, username?: string): boolean {
  return PASSWORD_RULES.every((r) => r.test(pw, username))
}
