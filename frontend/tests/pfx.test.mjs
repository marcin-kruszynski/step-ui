import assert from 'node:assert/strict'
import test from 'node:test'
import { validatePFXPassword } from '../src/lib/pfx.ts'

test('PFX passwords must survive the step password file and PKCS#12 encoding', () => {
  for (const password of [undefined, '', '  ', 'a\nb', 'a\rb', 'a\0b', 'test ', 'test\u00a0', 'test🔒']) {
    assert.equal(typeof validatePFXPassword(password), 'string')
  }
  assert.equal(validatePFXPassword(' Zażółć 密碼'), true)
})
