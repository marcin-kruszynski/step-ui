// Disposable loopback OIDC provider inside the browser's network namespace.
const fs=require('node:fs')
fs.writeFileSync('/tmp/groups','readers')
fs.writeFileSync('/tmp/deliveries','')
const http = require('node:http')
const crypto = require('node:crypto')
const {privateKey, publicKey} = crypto.generateKeyPairSync('rsa', {modulusLength:2048})
const issuer = 'http://127.0.0.1:9901'
const callback = process.argv[2]==='tls' ? 'https://localhost:8443/api/auth/oidc/callback' : 'http://localhost:8080/api/auth/oidc/callback'
const codes = new Map()
const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url')
http.createServer(async (req,res) => {
  const {pathname,searchParams:q} = new URL(req.url,issuer)
  const json = body => {res.setHeader('content-type','application/json'); res.end(JSON.stringify(body))}
  if (pathname === '/.well-known/openid-configuration') return json({
    issuer, authorization_endpoint:issuer+'/authorize', token_endpoint:issuer+'/token',
    jwks_uri:issuer+'/keys', id_token_signing_alg_values_supported:['RS256']
  })
  if (pathname.startsWith('/sink/')) {fs.appendFileSync('/tmp/deliveries','1\n'); return json({})}
  if (pathname === '/keys') return json({keys:[{...publicKey.export({format:'jwk'}),kid:'fixture',use:'sig',alg:'RS256'}]})
  if (pathname === '/authorize' && q.get('redirect_uri')===callback && q.get('client_id')==='lab') {
    const code = crypto.randomUUID()
    codes.set(code,q)
    res.writeHead(302,{Location:callback+'?'+new URLSearchParams({code,state:q.get('state')})})
    return res.end()
  }
  if (pathname === '/token') {
    let body=''
    for await (const chunk of req) body+=chunk
    const params=new URLSearchParams(body)
    const auth=codes.get(params.get('code'))
    if (auth && crypto.createHash('sha256').update(params.get('code_verifier')||'').digest('base64url')===auth.get('code_challenge')) {
      codes.delete(params.get('code'))
      const iat=Math.floor(Date.now()/1000)
      const msg=encode({alg:'RS256',kid:'fixture'})+'.'+encode({iss:issuer,aud:'lab',sub:'test-subject',
        iat,exp:iat+600,nonce:auth.get('nonce'),preferred_username:'labreader',groups:fs.readFileSync('/tmp/groups','utf8').trim().split(',')})
      return json({access_token:crypto.randomUUID(),token_type:'Bearer',expires_in:600,
        refresh_token:crypto.randomUUID(),id_token:msg+'.'+crypto.sign('sha256',Buffer.from(msg),privateKey).toString('base64url')})
    }
  }
  res.writeHead(400);res.end()
}).listen(9901,'127.0.0.1')
