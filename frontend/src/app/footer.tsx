export default function Footer() {
  const version = process.env.NEXT_PUBLIC_APP_VERSION
  return <footer className="mt-auto border-t border-line py-3 text-center text-xs text-subtle">
    Step UI{version && ` · Build ${version}`}
  </footer>
}
