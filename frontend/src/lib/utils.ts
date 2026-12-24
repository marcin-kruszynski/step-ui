import type { Certificate } from "./api"
import { type ClassValue, clsx } from "clsx"
import { twMerge } from "tailwind-merge"

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

export function formatCertificateSerial(cert: Pick<Certificate, 'serial' | 'serial_format'>) {
  return cert.serial_format === 'hex' && cert.serial ? `0x${cert.serial}` : cert.serial
}

export function formatDate(date: string | Date) {
  return new Date(date).toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

const dayMs = 86_400_000

export function getDaysUntilExpiry(notAfter: string) {
  const expiry = new Date(notAfter)
  const now = new Date()
  const diffTime = expiry.getTime() - now.getTime()
  const diffDays = Math.ceil(diffTime / dayMs)
  return diffDays
}

export function isExpired(notAfter: string) {
  return new Date(notAfter).getTime() <= Date.now()
}

// Text for the "Days Left" column. Past the expiry time it says how long
// ago instead of showing a negative day count.
export function formatDaysLeft(notAfter: string, remainingMs = Date.parse(notAfter) - Date.now()) {
  if (remainingMs <= 0) {
    const daysAgo = Math.floor(-remainingMs / dayMs)
    if (daysAgo === 0) return 'Expired under 1 day ago'
    return `Expired ${daysAgo} ${daysAgo === 1 ? 'day' : 'days'} ago`
  }
  if (remainingMs < dayMs) return 'Under 1 day'
  const days = Math.ceil(remainingMs / dayMs)
  return `${days} ${days === 1 ? 'day' : 'days'}`
}

export function getExpiryStatus(notAfter: string, remainingMs = Date.parse(notAfter) - Date.now()) {
  if (remainingMs <= 0) return 'expired'
  const days = Math.ceil(remainingMs / dayMs)
  if (days <= 7) return 'critical'
  if (days <= 30) return 'warning'
  return 'good'
}

export function downloadFile(data: string, filename: string, mimeType: string) {
  const blob = new Blob([data], { type: mimeType })
  const url = window.URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  document.body.removeChild(link)
  window.URL.revokeObjectURL(url)
}

export function downloadBase64File(base64Data: string, filename: string, mimeType: string) {
  const byteCharacters = atob(base64Data)
  const byteNumbers = new Array(byteCharacters.length)
  for (let i = 0; i < byteCharacters.length; i++) {
    byteNumbers[i] = byteCharacters.charCodeAt(i)
  }
  const byteArray = new Uint8Array(byteNumbers)
  const blob = new Blob([byteArray], { type: mimeType })
  const url = window.URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  document.body.removeChild(link)
  window.URL.revokeObjectURL(url)
}
