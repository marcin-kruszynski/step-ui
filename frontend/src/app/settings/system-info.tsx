'use client'

import { useEffect, useState } from 'react'
import { certificateApi, type VersionInfo } from '@/lib/api'

export default function SystemInfo() {
  const [info, setInfo] = useState<VersionInfo | null>()
  useEffect(() => {
    certificateApi.getVersion().then(setInfo).catch(() => setInfo(null))
  }, [])
  return <section className="panel p-4">
    <h2 className="text-lg font-medium">System information</h2>
    {info ? <dl className="text-sm">{Object.entries(info).map(([field, value]) =>
      <div className="flex gap-2" key={field}><dt>{field.replace('_', ' ')}</dt>
        <dd className="font-mono break-all">{value}</dd></div>)}</dl> :
      <p>{info === null ? 'Unavailable' : 'Loading…'}</p>}
  </section>
}
