export default function Footer() {
  return <footer className="mt-auto border-t border-gray-200 py-3 text-center text-xs text-gray-500">
    Step UI · Build {process.env.NEXT_PUBLIC_APP_VERSION || 'unknown'}
  </footer>
}
