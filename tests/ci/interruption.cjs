// Test-only loopback proxies. Drop exactly one response after the issuer
// returned a signed certificate. Keep counters outside the panel process.
const fs = require('node:fs')
const https = require('node:https')
const http = require('node:http')
const {X509Certificate} = require('node:crypto')
const path = '/managed/leaf/site.pem'
const ca = fs.readFileSync('/managed/leaf/root.crt')
let pem = fs.readFileSync(path)
let calls = 0
function proxy(issuer) {
  const server = https.createServer({key:pem,cert:pem}, (req,res) => {
    if(issuer && req.url==='/health'){
      if(fs.existsSync('/tmp/503')){res.writeHead(503);res.end();return}
      if(fs.existsSync('/tmp/cut')){res.destroy();return}
    }
    const sign = issuer && req.method==='POST' && req.url.endsWith('/sign')
    const drop = sign && fs.existsSync('/tmp/drop')
    if(sign) fs.writeFileSync('/tmp/calls',String(++calls))
    const headers = issuer ? {...req.headers,host:'127.0.0.1:9000'} :
      {...req.headers,'x-forwarded-proto':'https','x-forwarded-for':'127.0.0.1'}
    const upstream = (issuer ? https : http).request({ca,host:'127.0.0.1',port:issuer?9000:req.url.startsWith('/api/')?8080:3000,
      path:req.url,headers,method:req.method}, answer => {
      if(drop) {
        let bytes=''
        answer.on('data',data=>bytes+=data)
        answer.on('end',()=>{
          if(answer.statusCode<300) {
            const cert=new X509Certificate(JSON.parse(bytes).crt)
            if(!cert.checkHost(fs.existsSync('/tmp/site')?'localhost':'lost.example.test')) throw Error('unexpected subject')
            fs.writeFileSync('/tmp/accepted',String(calls))
          }
          res.destroy()
        })
      } else {
        res.writeHead(answer.statusCode,answer.headers)
        answer.pipe(res)
      }
    })
    upstream.on('error',()=>res.destroy())
    req.pipe(upstream)
  })
  server.listen(issuer?9443:8443,'127.0.0.1')
  return server
}
const servers=[proxy(process.argv[2]!=='legacy')]
if(process.argv[2]==='legacy'){
  fs.writeFileSync('/tmp/proxy-pid',String(process.pid))
}
setInterval(()=>{
  const next=fs.readFileSync(path)
  if(!next.equals(pem)){
    for(const server of servers) server.setSecureContext({key:next,cert:next})
    pem=next
  }
},300)
