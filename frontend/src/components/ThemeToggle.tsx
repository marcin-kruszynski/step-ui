'use client'

import { useEffect } from 'react'
import { Moon, Sun } from 'lucide-react'
import { saveTheme, syncTheme, themeKey } from '@/lib/theme'

export default function ThemeToggle() {
  useEffect(() => {
    const media = matchMedia('(prefers-color-scheme: dark)')
    const storage = (event: StorageEvent) => {
      if (event.key === themeKey || event.key === null) syncTheme()
    }
    media.addEventListener('change', syncTheme)
    window.addEventListener('storage', storage)
    return () => {
      media.removeEventListener('change', syncTheme)
      window.removeEventListener('storage', storage)
    }
  }, [])

  function toggle() {
    const scheme = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'
    saveTheme(scheme)
  }

  return <button type="button" className="icon-button theme-toggle" onClick={toggle}>
    <span className="when-light" title="Switch to dark theme"><Moon size={18} /><span className="sr-only">Switch to dark theme</span></span>
    <span className="when-dark" title="Switch to light theme"><Sun size={18} /><span className="sr-only">Switch to light theme</span></span>
  </button>
}
