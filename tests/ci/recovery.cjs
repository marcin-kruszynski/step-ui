const fs=require('node:fs')
const https=require('node:https')
const {randomUUID,X509Certificate,createHash}=require('node:crypto')
const {execFileSync}=require('node:child_process')
const assert=require('node:assert/strict')
const read=path=>fs.readFileSync(path,'utf8').trim()
const state=JSON.parse(read('/tmp/expected'))
const mode=process.argv[2]
const origin='https://localhost:8443'
const ca=read('/managed/leaf/root.crt')
assert.equal(createHash('sha256').update(new X509Certificate(ca).raw).digest('hex'),state.root)
let cookie='', marker='', leaf, stage='login'
function request(path,data,method=data?'POST':'GET',key,expected=200,token){
  return new Promise((resolve,reject)=>{
    const headers={Origin:origin,Cookie:cookie,'Content-Type':'application/json'}
    if(token) headers.Authorization='Bearer '+token
    if(marker) headers['X-Step-Session']=marker
    if(key) headers['Idempotency-Key']=key
    const req=https.request(origin+'/api/'+path,{method,headers,ca,agent:false,family:4},res=>{
      assert(res.socket.authorized)
      const peer=res.socket.getPeerCertificate(true)
      assert(peer.subjectaltname.includes('DNS:localhost') && peer.issuerCertificate.issuerCertificate.raw.equals(new X509Certificate(ca).raw))
      leaf=peer.fingerprint256
      if(res.headers['set-cookie'])cookie=res.headers['set-cookie'][0].split(';')[0]
      const chunks=[]
      res.on('data',chunk=>chunks.push(chunk))
      res.on('end',()=>{
        if(res.statusCode!==expected)return reject(Error('HTTP '+res.statusCode))
        const b=Buffer.concat(chunks)
        resolve(token?b:b.length?JSON.parse(b):{})
      })
    })
    req.on('error',reject)
    req.end(data?JSON.stringify(data):undefined)
  })
}
async function run(){
  await request('auth/login',{username:'operator',password:read('/login/admin')})
  marker=(await request('auth/me')).operation_session
  const key=()=>'ui.'+randomUUID()
  const sign=(path,data,k=key(),status)=>request('certs/'+path,data,'POST',k,status)
  const ticket=(token,status)=>request('terminal-download',null,'GET',null,status,token)
  const lost={cn:'lost.example.test',not_after_days:1}
  const lookup=async k=>(await request('operations')).operations.find(o=>o.key===k)
  if(mode==='offline'){
    assert.equal((await request('settings/ca')).ca_available,false)
    return
  }
  if(mode==='site'){
    const first=leaf
    await request('settings/ui-tls',{days:2},'PUT')
    for(let i=0;i<60;i++){
      await new Promise(resolve=>setTimeout(resolve,500))
      const state=(await request('settings/ca')).ui_tls
      if(state.error?.includes('unconfirmed')){
        assert(!state.can_edit && state.stopped && !state.pending && first===leaf)
        const health=await new Promise((resolve,reject)=>{
          https.get(origin+'/health',{ca,agent:false,family:4},res=>{
            const chunks=[]
            res.on('data',chunk=>chunks.push(chunk))
            res.on('end',()=>resolve(JSON.parse(Buffer.concat(chunks))))
          }).on('error',reject)
        })
        assert(health.renewal.stopped && health.renewal.error.includes('unconfirmed') && !health.renewal.pending)
        assert(!('days' in health.renewal))
        return
      }
    }
    throw Error('missing pending warning')
  }
  if(mode==='after'){
    stage='replay'
    const {pending,k,id,closed,issue,count}=JSON.parse(read('/tmp/replay'))
    await ticket(pending,410)
    assert(!(await sign('issue',issue,closed)).download)
    const op=await lookup(k)
    assert.equal(op.id,id)
    assert.equal(op.state,'unknown')
    assert(!(await sign('issue',lost,k)).download)
    assert.equal(Number(read('/tmp/calls')),count)
    assert.equal(Number(read('/tmp/accepted')),count)
    assert(!(await request('users')).users.some(u=>u.username==='reader'))
    console.log('PASS expired ticket, closed bundle, same unresolved case, no second CA call, access removed')
    return
  }
  if(mode==='rotate'){
  stage='rotation'
  const first=leaf
  await request('settings/ui-tls',{days:1},'PUT')
  for(let i=0;i<60&&leaf===first;i++){
    await new Promise(resolve=>setTimeout(resolve,500))
    await request('auth/me')
  }
  assert.notEqual(first,leaf)
  console.log('PASS verified TLS chain, name and live rotation')
  return
  }
  stage='pfx'
  const password=randomUUID()
  const result=await sign('issue',{cn:'export.example.test',format:'pfx',pfx_password:password,terminal_download:true,retain_certificate:true})
  const token=result.download.terminal.token
  const zip=await ticket(token,200)
  assert(zip.equals(Buffer.from(result.download.data,'base64')))
  await ticket(token,410)
  const pfx=execFileSync('python3',['-c',`import io,sys,zipfile
z=zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read()))
sys.stdout.buffer.write(z.read(next(n for n in z.namelist() if n.endswith('.p12'))))`],{input:zip})
  function check(pass){
    execFileSync('openssl',['pkcs12','-noout','-passin','env:FIXTURE'],{env:{FIXTURE:pass},input:pfx,stdio:['pipe','ignore','ignore']})
  }
  check(password)
  assert.throws(()=>check(randomUUID()))
  console.log('PASS protected PFX, single download and refusal')
  stage='reissue'
  const renewal=await sign(result.certificate.id+'/renew',{not_after_days:1})
  assert.notEqual(renewal.certificate.serial,result.certificate.serial)
  await sign(result.certificate.id+'/revoke',{})
  stage='csr'
  await sign('sign-csr',{csr_pem:read('/tmp/request'),retain_certificate:true})
  console.log('PASS reissue, revoke and CSR')
  stage='access'
  const user=(await request('users')).users.find(u=>u.username==='reader')
  await request('users/'+user.id,null,'DELETE')
  const closed=key(), issue={cn:'unused.example.test',terminal_download:true}
  const pending=(await sign('issue',issue,closed)).download.terminal.token
  stage='loss'
  const before=Number(read('/tmp/calls'))
  fs.writeFileSync('/tmp/drop','')
  const k=key()
  assert.equal((await sign('issue',lost,k,500)).code,'unknown')
  const op=await lookup(k)
  assert.equal(op.state,'unknown')
  assert.equal(Number(read('/tmp/accepted')),before+1)
  assert.equal(Number(read('/tmp/calls')),before+1)
  fs.writeFileSync('/tmp/replay',JSON.stringify({pending,k,id:op.id,closed,issue,count:before+1}),{mode:0o600})
  console.log('PASS one accepted CA signing, response lost, case unresolved')
}
run().catch(e=>{console.error('FAIL',stage,/^HTTP \d+$/.test(e.message)?e.message:e.name,e.stack.match(/recovery.cjs:\d+/)?.[0]);process.exitCode=1})
