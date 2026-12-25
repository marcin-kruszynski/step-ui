'use client'

export default function Footer() {
  const version = process.env.NEXT_PUBLIC_APP_VERSION
  return <footer className="mt-auto break-all border-t border-line py-3 text-center text-xs text-subtle">
    Step UI{version && ` · ${version} · Build ${process.env.NEXT_PUBLIC_BUILD_ID}`}
  </footer>
}
