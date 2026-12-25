import assert from 'node:assert/strict'
import test from 'node:test'
import { canAccessPage, panelPath } from '../src/lib/page-access.ts'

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

test('signing documents share the guarded pathname and deny viewers', () => {
  for (const [path, expected] of [['/issue/', '/issue'], ['/%69ssue.html', '/issue'],
    ['/sign%2Dcsr/', '/sign-csr'], ['/sign-csr.html', '/sign-csr']]) {
    assert.equal(panelPath(path), expected)
    assert.equal(canAccessPage(path, 'viewer'), false)
  }
  assert.equal(canAccessPage('/inventory%2Foperations', 'viewer'), false)
  assert.equal(canAccessPage('/%zz', 'viewer'), false)
})
