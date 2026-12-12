import { describe, expect, it } from 'vitest'
import { passwordMeetsPolicy } from '../lib/password'

describe('password policy (client mirror)', () => {
  it('accepts a compliant password', () => {
    expect(passwordMeetsPolicy('N3w-Strong-Pass!word', 'demo.analyst')).toBe(true)
  })
  it.each(['short1!A', 'alllowercase-123!', 'ALLUPPERCASE-123!', 'NoDigits-here!!', 'NoSpecial12345a'])('rejects %s', (pw) => {
    expect(passwordMeetsPolicy(pw)).toBe(false)
  })
  it('rejects passwords containing the username', () => {
    expect(passwordMeetsPolicy('X-demo.analyst-9!', 'demo.analyst')).toBe(false)
  })
})
