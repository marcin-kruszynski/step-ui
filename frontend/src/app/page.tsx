'use client'

import { PageTitle } from '@/app/navigation'

import { useEffect, useState } from 'react'
import { certificateApi, Certificate } from '@/lib/api'
import { formatDate, formatDaysLeft, getExpiryStatus } from '@/lib/utils'
import { Shield, AlertTriangle, CheckCircle, Clock, Plus, FileSignature, ArrowUpRight, Files } from 'lucide-react'
import Link from 'next/link'
import { useAuth } from '@/contexts/AuthContext'

export default function Dashboard() {
  const { admin: user } = useAuth()
  const isAdmin = user?.role === 'admin'
  const [certificates, setCertificates] = useState<Certificate[]>([])
  const [loading, setLoading] = useState(true)
  const [failed, setFailed] = useState(false)
  const [stats, setStats] = useState({
    total: 0,
    expiring: 0,
    expired: 0,
    active: 0,
  })

  const loadCertificates = async () => {
    setFailed(false)
    setLoading(true)
    try {
      const [recent, totals] = await Promise.all([
        certificateApi.listCertificates({ limit: 10 }), certificateApi.summary(),
      ])
      setCertificates(recent.certificates || [])
      setStats(totals)
    } catch (error) {
      setFailed(true)
      console.error('Failed to load certificates:', error)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadCertificates()
  }, [])

  const getStatusIcon = (status: string) => {
    switch (status) {
      case 'active':
        return <CheckCircle className="h-4 w-4 text-success" />
      case 'revoked':
        return <AlertTriangle className="h-4 w-4 text-danger" />
      case 'expired':
        return <Clock className="h-4 w-4 text-subtle" />
      default:
        return <Clock className="h-4 w-4 text-subtle" />
    }
  }

  const getExpiryColor = (notAfter: string) => {
    const status = getExpiryStatus(notAfter)
    switch (status) {
      case 'critical':
        return 'text-danger'
      case 'warning':
        return 'text-warning'
      case 'expired':
        return 'text-danger font-semibold'
      default:
        return 'text-success'
    }
  }

  const metrics = [
    { label: 'Total certificates', value: stats.total, icon: Files, tone: 'teal' },
    { label: 'Active', value: stats.active, icon: CheckCircle, tone: 'green' },
    { label: 'Expiring soon', value: stats.expiring, icon: AlertTriangle, tone: 'amber' },
    { label: 'Expired', value: stats.expired, icon: Clock, tone: 'red' },
  ]

  return (
    <div className="dashboard page-shell max-w-7xl">
      <header className="page-heading">
        <PageTitle>Certificate dashboard</PageTitle>
        {isAdmin && <div className="dashboard-actions">
          <Link className="primary-action" href="/issue"><Plus size={16} />Issue certificate</Link>
          <Link href="/sign-csr"><FileSignature size={16} />Sign CSR</Link>
        </div>}
      </header>
      {failed && <div role="alert" className="error-panel">Could not load certificate data. <button onClick={loadCertificates}>Try again</button></div>}
      <dl className="metrics" aria-label="Certificate summary">
        {metrics.map(({label, value, icon: Icon, tone}) => <div key={label} className="metric">
          <dt><span className={'metric-icon ' + tone}><Icon size={18} /></span>{label}</dt>
          <dd>{loading || failed ? '—' : value}</dd>
        </div>)}
      </dl>
      <section className="panel recent">
        <div className="section-heading">
          <h2>Recent certificates</h2>
          <Link href="/inventory">View inventory <ArrowUpRight size={16} /></Link>
        </div>
        {loading || failed || !certificates.length ? <div className="empty-state" role="status">
          <Shield size={29} />
          <strong>{loading ? 'Loading certificates…' : failed ? 'Certificate list unavailable' : 'No certificates yet'}</strong>
          {!loading && !failed && <p>Issued certificates will appear here.</p>}
        </div> : (
          <div className="overflow-x-auto">
            <table role="table" className="record-table min-w-full divide-y divide-line">
              <thead className="bg-canvas">
                <tr>
                  <th scope="col" className="px-4 py-2 text-left text-xs font-medium text-subtle uppercase tracking-wider">
                    Certificate
                  </th>
                  <th scope="col" className="px-4 py-2 text-left text-xs font-medium text-subtle uppercase tracking-wider">
                    Status
                  </th>
                  <th scope="col" className="px-4 py-2 text-left text-xs font-medium text-subtle uppercase tracking-wider">
                    Expires
                  </th>
                  <th scope="col" className="px-4 py-2 text-left text-xs font-medium text-subtle uppercase tracking-wider">
                    Days Left
                  </th>
                  <th scope="col" className="px-4 py-2 text-left text-xs font-medium text-subtle uppercase tracking-wider">
                    Created
                  </th>
                </tr>
              </thead>
              <tbody className="bg-surface divide-y divide-line">
                {certificates.slice(0, 10).map((cert: Certificate) => (
                  <tr key={cert.id} className="hover:bg-canvas">
                    <td data-label="Certificate" className="px-4 py-2.5 whitespace-nowrap">
                      <div>
                        <div className="text-sm font-medium text-ink">{cert.cn}</div>
                        {cert.sans && cert.sans.length > 0 && (
                          <div className="text-sm text-subtle">
                            SANs: {cert.sans.slice(0, 2).join(', ')}
                            {cert.sans.length > 2 && ` +${cert.sans.length - 2} more`}
                          </div>
                        )}
                      </div>
                    </td>
                    <td data-label="Status" className="px-4 py-2.5 whitespace-nowrap">
                      <div className="flex items-center">
                        {getStatusIcon(cert.status)}
                        <span className="ml-2 text-sm text-ink capitalize">{cert.status}</span>
                      </div>
                    </td>
                    <td data-label="Expires" className="px-4 py-2.5 whitespace-nowrap text-sm text-ink">
                      {formatDate(cert.not_after)}
                    </td>
                    <td data-label="Days left" className="px-4 py-2.5 whitespace-nowrap">
                      <span className={`text-sm font-medium ${getExpiryColor(cert.not_after)}`}>
                        {formatDaysLeft(cert.not_after)}
                      </span>
                    </td>
                    <td data-label="Created" className="px-4 py-2.5 whitespace-nowrap text-sm text-subtle">
                      {formatDate(cert.created_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  )
}
