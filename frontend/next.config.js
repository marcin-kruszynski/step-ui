const retiredApiTokenError = require('./src/retired-api-token')

// Reject legacy NEXT_PUBLIC_* settings before Next.js can inline them.
const error = retiredApiTokenError()
if (error) throw new Error(error)

/** @type {import('next').NextConfig} */
const nextConfig = {
  ...(process.env.NODE_ENV === 'development' ? {
    async rewrites() {
      return ['/api/:path*', '/login', '/config', '/health', '/readyz', '/roots.pem', '/root.cer'].map(source => ({
        source, destination: 'http://127.0.0.1:8080' + source,
      }))
    },
  } : { output: 'export' }),
}

module.exports = nextConfig
