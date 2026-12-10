import { redirect } from 'next/navigation'

export default async function LoginPage({ searchParams }: { searchParams: Promise<{ sso_error?: string }> }) {
  const { sso_error } = await searchParams
  redirect(sso_error ? '/?sso_error=' + encodeURIComponent(sso_error) : '/')
}
