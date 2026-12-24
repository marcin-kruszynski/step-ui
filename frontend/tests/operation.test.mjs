import test from 'node:test'
import assert from 'node:assert/strict'
import { operationFailure, operationHeaders, operationSlot, mergeStatus, unresolved } from '../src/lib/operation.ts'

test('operation slots isolate owner, CA, form and renewal source', () => {
  const slots = ['scope1', 'scope2'].flatMap(scope =>
    ['issue', 'csr', 'renew:a', 'renew:b'].map(form => operationSlot(scope, form)))
  assert.equal(new Set(slots).size, 8)
  assert.deepEqual(operationHeaders('ui.A', 'session'), { 'Idempotency-Key': 'ui.A', 'X-Step-Session': 'session' })
})

test('no response, 408, missing status and untrusted errors leave the outcome unknown', () => {
  for (const status of [0, 400, 404, 408, 500, 503]) {
    const result = operationFailure('A', status ? { status, headers: {}, data: { error: 'synthetic diagnostic' } } : undefined)
    assert.deepEqual(result, { key: 'A', state: 'unknown' })
    assert.ok(unresolved(result.state))
  }
  assert.equal(operationFailure('A', { status: 400, headers: { 'x-step-operation': 'rejected' } }).state, 'rejected')
})

test('confirmed signing and S01 recovery instructions survive a failed or stale status read', () => {
  for (const code of ['inventory_failed', 'delivery_failed']) {
    const result = operationFailure('A', { status: 408, headers: {}, data: { code, serial: '123456789012345678901234567890' } })
    assert.equal(result.state, code)
    assert.equal(result.serial, '123456789012345678901234567890')
    assert.equal(mergeStatus(result), result)
    assert.equal(mergeStatus(result, { key: 'A', state: 'processing' }), result)
  }
  const done = { key: 'A', state: 'completed', certificate_id: 'id' }
  assert.equal(mergeStatus(done, { key: 'A', state: 'unknown' }), done)
  assert.ok(!unresolved(done.state))
})

test('only an explicit refusal unlocks oversized requests and a later read can add a record link', () => {
  assert.equal(operationFailure('A', { status: 413, headers: {} }).state, 'unknown')
  assert.equal(operationFailure('A', { status: 413, headers: { 'x-step-operation': 'rejected' } }).state, 'rejected')
  const delivery = { key: 'A', state: 'delivery_failed', serial: '123' }
  assert.equal(mergeStatus(delivery, { ...delivery, certificate_id: 'record' }).certificate_id, 'record')
})

test('a known serial conflict survives late results even when the lookup key is an alias', () => {
  const conflict = mergeStatus({ key: 'alias', state: 'processing' },
    { key: 'original', serial: '123', state: 'completed', serial_conflict: true })
  assert.equal(conflict.state, 'unknown')
  for (const state of ['delivery_failed', 'completed', 'rejected', 'signed', 'inventory_failed']) {
    assert.equal(mergeStatus(conflict, { key: 'alias', state, serial: '123' }), conflict)
  }
})
