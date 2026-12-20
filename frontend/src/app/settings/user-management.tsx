'use client'

import Modal from '@/components/Modal'

import { useEffect, useState } from 'react'
import { useForm } from 'react-hook-form'
import { accountsApi, Role, UserAccount } from '@/lib/api'
import { useAuth } from '@/contexts/AuthContext'
import { formatDate } from '@/lib/utils'
import { UserPlus, Trash2, KeyRound, X } from 'lucide-react'
import { toast } from 'react-hot-toast'

interface AddUserFormData {
  username: string
  password: string
  role: Role
}

interface ResetPasswordFormData {
  password: string
}

// Rendered only when the logged-in user is an admin (see settings/page.tsx) --
// the backend independently 403s every one of these calls for a viewer, so
// this is purely about not showing controls that can't work, not the actual
// access control.
export default function UserManagement() {
  const { admin: currentUser, refresh } = useAuth()
  const [users, setUsers] = useState<UserAccount[]>([])
  const [loading, setLoading] = useState(true)
  const [resetTarget, setResetTarget] = useState<UserAccount | null>(null)
  const [revoking, setRevoking] = useState<number | null>(null)

  const loadUsers = async () => {
    try {
      setUsers(await accountsApi.listUsers())
    } catch (error) {
      console.error('Failed to load user accounts:', error)
      toast.error('Failed to load user accounts')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadUsers()
  }, [])

  const {
    register: registerAdd,
    handleSubmit: handleSubmitAdd,
    reset: resetAddForm,
    formState: { errors: addErrors },
  } = useForm<AddUserFormData>({
    defaultValues: { username: '', password: '', role: 'viewer' },
  })

  const [addingUser, setAddingUser] = useState(false)

  const onAddUser = async (data: AddUserFormData) => {
    setAddingUser(true)
    try {
      await accountsApi.createUser(data)
      toast.success(`Account "${data.username}" created`)
      resetAddForm()
      loadUsers()
    } catch (error: any) {
      toast.error(error.response?.data?.error || 'Failed to create account')
    } finally {
      setAddingUser(false)
    }
  }

  const handleRoleChange = async (targetUser: UserAccount, role: Role) => {
    if (role === targetUser.role) return
    try {
      await accountsApi.updateUser(targetUser.id, { role })
      toast.success(`${targetUser.username} is now ${role}`)
      loadUsers()
    } catch (error: any) {
      // Most likely cause: this is the last remaining admin -- the backend
      // refuses to demote it so the instance can't lock everyone out.
      toast.error(error.response?.data?.error || 'Failed to change role')
      loadUsers()
    }
  }

  const revokeSessions = async (user: UserAccount) => {
    if (revoking !== null || user.auth_source !== 'oidc') return
    const self = user.id === currentUser?.id
    if (!confirm(`End all Step UI sessions for "${user.username}"?${self ? ' This signs you out too.' : ''} The account will stay. They can sign in again if their SSO groups allow it.`)) return
    setRevoking(user.id)
    try {
      await accountsApi.revokeSSOSessions(user.id)
      toast.success(`Ended all Step UI sessions for "${user.username}"`)
      if (self) await refresh()
    } catch {
      toast.error('Could not end SSO sessions')
    } finally {
      setRevoking(null)
    }
  }

  const handleDelete = async (targetUser: UserAccount) => {
    const prompt =
      targetUser.auth_source === 'oidc'
        ? `Delete SSO account "${targetUser.username}"? This signs them out. If they're still in an allowed group at the identity provider, the account is recreated at their next sign-in -- remove them from the group there to block access.`
        : `Delete account "${targetUser.username}"? This can't be undone.`
    if (!confirm(prompt)) {
      return
    }
    try {
      await accountsApi.deleteUser(targetUser.id)
      toast.success(`Account "${targetUser.username}" deleted`)
      loadUsers()
    } catch (error: any) {
      toast.error(error.response?.data?.error || 'Failed to delete account')
    }
  }

  const {
    register: registerReset,
    handleSubmit: handleSubmitReset,
    reset: resetResetForm,
    formState: { errors: resetErrors },
  } = useForm<ResetPasswordFormData>({ defaultValues: { password: '' } })

  const [resettingPassword, setResettingPassword] = useState(false)

  const closeResetModal = () => {
    setResetTarget(null)
    resetResetForm()
  }

  const onResetPassword = async (data: ResetPasswordFormData) => {
    if (!resetTarget) return
    setResettingPassword(true)
    try {
      await accountsApi.updateUser(resetTarget.id, { password: data.password })
      toast.success(`Password changed for "${resetTarget.username}" -- any active session for that account was signed out`)
      closeResetModal()
    } catch (error: any) {
      toast.error(error.response?.data?.error || 'Failed to change password')
    } finally {
      setResettingPassword(false)
    }
  }

  return (
    <div className="panel">
      <div className="px-4 py-2.5 border-b border-line">
        <h2 className="text-base font-semibold text-ink">User Accounts</h2>
        <p className="mt-1 text-sm text-subtle">
          Admins can do everything below; viewers can view certificates and CA settings but
          can&apos;t issue, sign, renew, revoke, or manage accounts. Accounts marked SSO sign in
          through the identity provider. Their role reflects the last confirmed groups.
          Step UI rechecks active SSO sessions automatically. End sessions here for immediate sign-out.
        </p>
      </div>

      <div className="overflow-x-auto">
        <table role="table" className="record-table min-w-full divide-y divide-line">
          <thead className="bg-canvas">
            <tr>
              <th scope="col" className="px-4 py-2 text-left text-xs font-medium text-subtle uppercase tracking-wider">
                Username
              </th>
              <th scope="col" className="px-4 py-2 text-left text-xs font-medium text-subtle uppercase tracking-wider">
                Role
              </th>
              <th scope="col" className="px-4 py-2 text-left text-xs font-medium text-subtle uppercase tracking-wider">
                Created
              </th>
              <th scope="col" className="px-4 py-2 text-left text-xs font-medium text-subtle uppercase tracking-wider">
                Actions
              </th>
            </tr>
          </thead>
          <tbody className="bg-surface divide-y divide-line">
            {loading ? (
              <tr>
                <td colSpan={4} className="px-4 py-2.5 text-sm text-subtle">
                  Loading…
                </td>
              </tr>
            ) : (
              users.map((u) => {
                const isSelf = u.id === currentUser?.id
                const isSso = u.auth_source === 'oidc'
                return (
                  <tr key={u.id} className="hover:bg-canvas">
                    <td data-label="Username" className="px-4 py-2.5 whitespace-nowrap text-sm font-medium text-ink">
                      {u.username}
                      {isSso && (
                        <span className="ml-2 inline-flex items-center rounded px-1.5 py-0.5 text-xs font-medium bg-tint text-brand">
                          SSO
                        </span>
                      )}
                      {isSelf && <span className="ml-2 text-xs text-subtle">(you)</span>}
                    </td>
                    <td data-label="Role" className="px-4 py-2.5 whitespace-nowrap">
                      {isSso ? (
                        <span className="text-sm">{u.role === 'none' ? 'No access' : u.role}</span>
                      ) : <select
                        aria-label={`Role for ${u.username}`}
                        value={u.role}
                        onChange={(e) => handleRoleChange(u, e.target.value as Role)}
                        className="text-sm border-control rounded-md shadow-sm focus:ring-brand focus:border-brand disabled:bg-canvas disabled:text-subtle disabled:cursor-not-allowed"
                      >
                        <option value="admin">admin</option>
                        <option value="viewer">viewer</option>
                      </select>}
                    </td>
                    <td data-label="Created" className="px-4 py-2.5 whitespace-nowrap text-sm text-subtle">
                      {formatDate(u.created_at)}
                    </td>
                    <td data-label="Actions" className="px-4 py-2.5 whitespace-nowrap text-sm font-medium">
                      <div className="flex space-x-3">
                        {isSso ? (
                          <button
                            type="button"
                            onClick={() => revokeSessions(u)}
                            disabled={revoking !== null}
                            aria-label={`End all Step UI sessions for ${u.username}`}
                            className="text-brand hover:underline disabled:text-subtle disabled:cursor-not-allowed"
                          >
                            {revoking === u.id ? 'Ending…' : 'End sessions'}
                          </button>
                        ) : <button
                          onClick={() => setResetTarget(u)}
                          className="text-brand hover:text-brand disabled:text-subtle disabled:cursor-not-allowed"
                          title="Change password"
                        >
                          <KeyRound className="h-4 w-4" />
                        </button>}
                        <button
                          onClick={() => handleDelete(u)}
                          disabled={isSelf}
                          className="text-danger hover:text-danger disabled:text-subtle disabled:cursor-not-allowed"
                          title={isSelf ? "You can't delete your own account while logged in as it" : 'Delete account'}
                        >
                          <Trash2 className="h-4 w-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                )
              })
            )}
          </tbody>
        </table>
      </div>

      {/* Add User */}
      <div className="px-4 py-2.5 border-t border-line">
        <h3 className="text-sm font-medium text-ink mb-3">Add User</h3>
        <form onSubmit={handleSubmitAdd(onAddUser)} className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4 items-end">
          <div>
            <label htmlFor="new-username" className="block text-sm font-medium text-body">
              Username
            </label>
            <input
              {...registerAdd('username', { required: 'Username is required' })}
              id="new-username"
              type="text"
              className="mt-1 block w-full border-control rounded-md shadow-sm focus:ring-brand focus:border-brand sm:text-sm"
            />
            {/* Always rendered, error or not -- a non-breaking space holds
                this line's height so the row below (Password, in
                particular) never grows or shrinks depending on which
                field currently has a validation error. Pressing Enter
                after just the username (a plain browser default -- any
                single text input submits its form on Enter) used to make
                this exact swap happen, visibly shoving Password out of
                line with everything else. */}
            <p className="mt-1 text-sm text-danger min-h-[1.25rem]">
              {addErrors.username?.message || ' '}
            </p>
          </div>
          <div>
            <label htmlFor="new-password" className="block text-sm font-medium text-body">
              Password
            </label>
            <input
              {...registerAdd('password', {
                required: 'Password is required',
                minLength: { value: 12, message: 'At least 12 characters' },
              })}
              id="new-password"
              type="password"
              autoComplete="new-password"
              className="mt-1 block w-full border-control rounded-md shadow-sm focus:ring-brand focus:border-brand sm:text-sm"
            />
            <p className="mt-1 text-sm text-danger min-h-[1.25rem]">
              {addErrors.password?.message || ' '}
            </p>
          </div>
          <div>
            <label htmlFor="new-role" className="block text-sm font-medium text-body">
              Role
            </label>
            <select
              {...registerAdd('role')}
              id="new-role"
              className="mt-1 block w-full border-control rounded-md shadow-sm focus:ring-brand focus:border-brand sm:text-sm"
            >
              <option value="viewer">viewer</option>
              <option value="admin">admin</option>
            </select>
            {/* No validation error ever lands here -- this is purely to
                match the reserved-height line in the other three cells,
                so this row's height doesn't depend on which field errors. */}
            <p className="mt-1 text-sm min-h-[1.25rem]">{' '}</p>
          </div>
          <div>
            <label className="block text-sm font-medium text-body invisible">Add</label>
            <button
              type="submit"
              disabled={addingUser}
              className="w-full inline-flex items-center justify-center px-4 py-2 border border-transparent rounded-md shadow-sm text-sm font-medium text-white bg-action hover:bg-action-hover disabled:opacity-50 disabled:cursor-not-allowed"
            >
              <UserPlus className="h-4 w-4 mr-2" />
              {addingUser ? 'Adding…' : 'Add User'}
            </button>
            <p className="mt-1 text-sm min-h-[1.25rem]">{' '}</p>
          </div>
        </form>
      </div>

      {/* Change Password Modal */}
      {resetTarget && (
        <Modal titleId="password-title" onClose={closeResetModal}>
          <div className="flex items-center justify-between mb-4">
            <h3 id="password-title" className="text-base font-semibold text-ink">
              Change Password — {resetTarget.username}
            </h3>
            <button aria-label="Close dialog" onClick={closeResetModal} className="text-subtle hover:text-body">
              <X className="h-6 w-6" />
            </button>
          </div>
          <form onSubmit={handleSubmitReset(onResetPassword)} className="space-y-4">
            <div>
              <label htmlFor="reset-password" className="block text-sm font-medium text-body">
                New Password
              </label>
              <input
                {...registerReset('password', {
                  required: 'Password is required',
                  minLength: { value: 12, message: 'At least 12 characters' },
                })}
                id="reset-password"
                type="password"
                autoComplete="new-password"
                autoFocus
                className="mt-1 block w-full border-control rounded-md shadow-sm focus:ring-brand focus:border-brand sm:text-sm"
              />
              {resetErrors.password && (
                <p className="mt-1 text-sm text-danger">{resetErrors.password.message}</p>
              )}
              <p className="mt-2 text-sm text-subtle">
                This immediately signs out any device currently logged in as {resetTarget.username}.
              </p>
            </div>
            <div className="flex justify-end space-x-3">
              <button
                type="button"
                onClick={closeResetModal}
                className="px-4 py-2 border border-control rounded-md shadow-sm text-sm font-medium text-body bg-surface hover:bg-canvas"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={resettingPassword}
                className="px-4 py-2 border border-transparent rounded-md shadow-sm text-sm font-medium text-white bg-action hover:bg-action-hover disabled:opacity-50 disabled:cursor-not-allowed"
              >
                {resettingPassword ? 'Saving…' : 'Save'}
              </button>
            </div>
          </form>
        </Modal>
      )}
    </div>
  )
}
