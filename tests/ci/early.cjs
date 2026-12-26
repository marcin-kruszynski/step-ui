const fs = require('node:fs')
const assert = require('node:assert/strict')
const {X509Certificate,createHash} = require('node:crypto')
const [origin,mode] = process.argv.slice(2)
const headers = {Origin:origin,'Content-Type':'application/json'}
async function call(path,body) {
  const response = await fetch('http://127.0.0.1:8080/api/'+path,{
    headers,method:body?'POST':'GET',body:JSON.stringify(body)
  })
  assert(response.ok)
  if (response.headers.has('set-cookie')) headers.Cookie=response.headers.get('set-cookie').split(';')[0]
  return response
}
async function run(){
  const password=fs.readFileSync('/login/admin','utf8').trim()
  assert.equal((await (await call('auth/login',{username:'operator',password})).json()).role,'admin')
  if(mode==='seed') {
    await call('certs/issue',{cn:'fixture.example.test',sans:['fixture.example.test'],not_after_days:2,
      format:'pem',retain_certificate:true,key_type:'ec-p384'})
  }
  const records=(await (await call('certs')).json()).certificates
  assert.equal(records.length,1)
  const {id,serial,cn,status}=records[0]
  assert.equal(status,'active')
  const leaf=Buffer.from(await (await call('certs/'+id+'/download')).arrayBuffer())
  assert.equal(BigInt('0x'+new X509Certificate(leaf).serialNumber).toString(),serial)
  const proof={records:[{id,serial,cn,status,hash:createHash('sha256').update(leaf).digest('hex')}]}
  if(mode==='seed') fs.writeFileSync('/tmp/expected',JSON.stringify(proof))
  else assert.deepEqual(proof,JSON.parse(fs.readFileSync('/tmp/expected')))
}
run().catch(()=>process.exitCode=1)
