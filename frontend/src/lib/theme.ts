export const themeKey = 'step-ui-theme'

function applyTheme(preference: string | null) {
  const scheme = preference === 'dark' || preference === 'light'
    ? preference
    : window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
  document.documentElement.dataset.theme = scheme
}

export function saveTheme(preference: 'light' | 'dark' | null) {
  applyTheme(preference)
  try {
    if (preference) localStorage.setItem(themeKey, preference)
    else localStorage.removeItem(themeKey)
  } catch { /* Storage is optional in private or restricted contexts. */ }
}

export function syncTheme() {
  try { applyTheme(localStorage.getItem(themeKey)) } catch { /* Keep this tab's choice. */ }
}

// Run before the first paint, including when browser storage is unavailable.
export const themeBootstrap = `(() => {
  let scheme = matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
  try {
    const saved = localStorage.getItem('${themeKey}')
    if (saved === 'dark' || saved === 'light') scheme = saved
  } catch {}
  document.documentElement.dataset.theme = scheme
})()`
