'use client'

import { useEffect, useState } from 'react'

export default function BuildWarning() {
  const [changed, setChanged] = useState(false)
  useEffect(() => {
    const failed = (event: Event) => {
      const script = event.target
      if (script instanceof HTMLScriptElement && script.src.startsWith(location.origin + '/_next/static/')) {
        setChanged(true)
      }
    }
    window.addEventListener('error', failed, true)
    return () => window.removeEventListener('error', failed, true)
  }, [])
  return changed ? <div role="alert" className="sticky top-0 z-50 border-b border-danger bg-surface p-3 text-center font-semibold text-danger">
    Step UI has changed. Save your open files before reloading.
  </div> : null
}
