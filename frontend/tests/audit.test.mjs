import assert from 'node:assert/strict'
import test from 'node:test'
import { canAccessPage } from '../src/lib/page-access.ts'

test('the Audit Log menu and direct page require an administrator', () => {
  for (const path of ['/audit', '/audit/', '/issue', '/sign-csr']) {
    assert.equal(canAccessPage(path), false)
    assert.equal(canAccessPage(path, 'viewer'), false)
    assert.equal(canAccessPage(path, 'admin'), true)
  }
  for (const path of ['/', '/inventory', '/archive', '/alerts', '/settings']) {
    assert.equal(canAccessPage(path, 'viewer'), true)
  }
})
