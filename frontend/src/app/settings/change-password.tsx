'use client'

import { useState, type FormEvent } from 'react'
import axios from 'axios'
import { authApi } from '@/lib/auth'

export default function ChangePassword() {
  const [open, setOpen] = useState(false)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (saving) return
    const values = new FormData(event.currentTarget)
    const current = String(values.get('current') ?? '')
    const replacement = String(values.get('replacement') ?? '')
    if (replacement !== values.get('confirmation')) {
      setError('The new passwords do not match.')
      return
    }
    setError('')
    setSaving(true)
    try {
      await authApi.changePassword(current, replacement)
      setOpen(false)
      setNotice('Password changed. Your other sessions have been signed out.')
    } catch (err) {
      setError((axios.isAxiosError(err) && err.response?.data?.error) || 'Could not change your password. Please try again.')
    } finally {
      setSaving(false)
    }
  }

  return (
    <section className="rounded-lg bg-white p-6 shadow">
      <h2 className="text-lg font-medium text-gray-900">My account</h2>
      {!open && <button type="button" className="mt-3 text-sm font-medium text-blue-700" onClick={() => {
        setError('')
        setNotice('')
        setOpen(true)
      }}>Change my password</button>}
      {open && <form className="mt-4 max-w-md space-y-4" onSubmit={submit}>
        <p className="text-sm text-gray-600">Changing your password signs out your other sessions. You stay signed in here.</p>
        <label className="block text-sm font-medium">Current password
          <input name="current" type="password" autoComplete="current-password" required className="mt-1 block w-full rounded border p-2" />
        </label>
        <label className="block text-sm font-medium">New password (at least 12 characters)
          <input name="replacement" type="password" autoComplete="new-password" minLength={12} required className="mt-1 block w-full rounded border p-2" />
        </label>
        <label className="block text-sm font-medium">Confirm new password
          <input name="confirmation" type="password" autoComplete="new-password" required className="mt-1 block w-full rounded border p-2" />
        </label>
        {error && <p role="alert" className="text-sm text-red-700">{error}</p>}
        <div className="flex items-center gap-4">
          <button type="submit" disabled={saving} className="rounded bg-blue-700 px-4 py-2 text-sm font-medium text-white disabled:opacity-50">
            {saving ? 'Saving…' : 'Save new password'}
          </button>
          <button type="button" disabled={saving} onClick={() => setOpen(false)} className="text-sm text-gray-700">Cancel</button>
        </div>
      </form>}
      <p role="status" className="text-sm text-green-700">{notice}</p>
    </section>
  )
}
