'use client'

import { useEffect, useState } from 'react'
import { certificateApi, getFrontendSystemInfo } from '@/lib/api'

export default function SystemInfo() {
  const [info, setInfo] = useState<Record<string, Record<string, string> | null>>({})
  useEffect(() => {
    getFrontendSystemInfo().then(value => setInfo(old => ({ ...old, Frontend: { ...value } })))
      .catch(() => setInfo(old => ({ ...old, Frontend: null })))
    certificateApi.getVersion().then(value => setInfo(old => ({ ...old, Backend: { ...value } })))
      .catch(() => setInfo(old => ({ ...old, Backend: null })))
  }, [])
  return <section className="rounded-lg bg-white p-6 shadow">
    <h2 className="text-lg font-medium">System information</h2>
    <div className="mt-4 grid gap-4 sm:grid-cols-2">{['Frontend', 'Backend'].map(name =>
      <div key={name}><h3 className="font-medium">{name}</h3>
        {info[name] ? <dl className="text-sm">{Object.entries(info[name]).map(([field, value]) =>
          <div className="flex gap-2" key={field}><dt>{field.replace('_', ' ')}</dt><dd className="font-mono break-all">{value}</dd></div>)}</dl> :
          <p>{info[name] === null ? 'Unavailable' : 'Loading…'}</p>}
      </div>)}</div>
  </section>
}
