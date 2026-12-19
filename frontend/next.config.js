const retiredApiTokenError = require('./src/retired-api-token')

// Reject legacy NEXT_PUBLIC_* settings before Next.js can inline them.
const error = retiredApiTokenError()
if (error) throw new Error(error)

/** @type {import('next').NextConfig} */
const nextConfig = {
  output: 'standalone',
}

module.exports = nextConfig
