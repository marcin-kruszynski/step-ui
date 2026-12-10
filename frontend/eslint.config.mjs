import nextCoreWebVitals from 'eslint-config-next/core-web-vitals'

const eslintConfig = [
  ...nextCoreWebVitals,
  // These client-side pages load API state when the active account or route changes.
  { rules: { 'react-hooks/set-state-in-effect': 'off' } },
]

export default eslintConfig
