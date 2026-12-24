export type OperationState = 'processing' | 'unknown' | 'signed' | 'completed' | 'inventory_failed' | 'delivery_failed' | 'rejected'
export type Operation = {
  key: string
  state: OperationState
  serial?: string
  certificate_id?: string
  message?: string
  reconciled?: boolean
  serial_conflict?: boolean
}

export function operationSlot(scope: string, form: string) {
  return JSON.stringify(['step-ui-operation', scope, form])
}

export function unresolved(state: OperationState) {
  return state !== 'completed' && state !== 'delivery_failed' && state !== 'rejected'
}

export function operationHeaders(key: string, session: string) {
  return { 'Idempotency-Key': key, 'X-Step-Session': session }
}

// Only server-confirmed refusals are safe to correct. A missing row or
// network error never clears a known result or proves the request failed.
export function operationFailure(key: string, response?: {
  status: number
  headers: Record<string, unknown>
  data?: { serial_conflict?: boolean, code?: string, error?: string, serial?: string, certificate?: { id?: string, serial?: string } }
}): Operation {
  const data = response?.data
  if (data?.serial_conflict) return { key, state: 'unknown', serial: data.serial, serial_conflict: true }
  if (data?.code === 'inventory_failed' || data?.code === 'delivery_failed') {
    return { key, state: data.code, serial: data.certificate?.serial || data.serial, certificate_id: data.certificate?.id }
  }
  if (data?.code === 'unknown' && data.serial) return { key, state: 'unknown', serial: data.serial }
  if (response?.status !== 408 && response?.headers?.['x-step-operation'] === 'rejected') {
    return { key, state: 'rejected', message: typeof data?.error === 'string' ? data.error : undefined }
  }
  return { key, state: 'unknown' }
}

export function mergeStatus(previous: Operation, next?: Operation): Operation {
  if (next?.serial_conflict) return { ...next, state: 'unknown' }
  if (previous.serial_conflict) return previous
  if (!next) return previous.state === 'processing' ? { ...previous, state: 'unknown' } : previous
  if (previous.key === next.key && previous.state === next.state && !previous.certificate_id &&
      next.certificate_id && (!previous.serial || previous.serial === next.serial)) return next
  if (!unresolved(previous.state) || (previous.serial && !next.serial)) return previous
  return next
}
