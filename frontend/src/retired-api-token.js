// Build and development must reject retired settings before Next can inline them.
module.exports = function retiredApiTokenError() {
  const name = [
    'API_AUTH_TOKEN', 'API_AUTH_TOKEN_FILE',
    'NEXT_PUBLIC_API_AUTH_TOKEN', 'NEXT_PUBLIC_API_AUTH_TOKEN_FILE',
  ].find(key => process.env[key])
  if (name) return `${name} is no longer supported. Restrict backend access before removing it. See docs/migration.md#api-auth-token`
}
