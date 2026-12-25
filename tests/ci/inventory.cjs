// Derive the required payload from Next's compiler output, never from out/.
const { readdirSync, readFileSync } = require('node:fs')
const { createHash } = require('node:crypto')
function record(source, name) {
  const digest = createHash('sha256').update(readFileSync(source)).digest('hex')
  console.log(digest + '  ./' + name)
}
function files(root) {
  return readdirSync(root, { recursive: true, withFileTypes: true })
    .filter(entry => entry.isFile())
    .map(entry => (entry.parentPath + '/' + entry.name).slice(root.length + 1))
}
for (const name of files('.next/static')) record('.next/static/' + name, '_next/static/' + name)
for (const name of files('.next/server/app')) {
  // Internal error documents are not routes in the Go panel.
  if (!name.endsWith('.rsc') || name.startsWith('_global-error.') || name.startsWith('_not-found.')) continue
  const segment = name.match(/^(.+)\.segments\/(.+)\.segment\.rsc$/)
  const target = segment
    ? (segment[1] === 'index' ? '' : segment[1] + '/') + '__next.' + segment[2].replaceAll('/', '.') + '.txt'
    : name.replace(/\.rsc$/, '.txt')
  record('.next/server/app/' + name, target)
}
