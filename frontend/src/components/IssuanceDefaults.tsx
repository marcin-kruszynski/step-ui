'use client'

import { useEffect, useState, type ReactNode } from 'react'
import { certificateApi, type CASettings } from '@/lib/api'

export default function IssuanceDefaults({ children }: { children: (settings: CASettings | null) => ReactNode }) {
  const [settings, setSettings] = useState<CASettings | null>()

  useEffect(() => {
    let active = true
    certificateApi.getCASettings().then(result => {
      if (active) setSettings(result)
    }).catch(() => {
      if (active) setSettings(null)
    })
    return () => { active = false }
  }, [])

  if (settings === undefined) return <p role="status" className="p-6">Loading certificate defaults…</p>
  return <>
    {settings === null && <p role="alert" className="p-4 text-warning bg-warning-soft">Saved settings could not be loaded. Check the selected values before submitting.</p>}
    {children(settings)}
  </>
}
