// Opens the locked box, runs the checks inside it, and shows only what passed and what failed.
//   node check.mjs lock FOLDER    makes box/ from a folder
//   node check.mjs open FOLDER    puts the box's files into a folder
//   node check.mjs run FOLDER     runs its checks and keeps the full notes locked, in notes.locked
//   node check.mjs read FILE      reads those notes
//   node check.mjs hello FILE     makes a lock for this run only, and writes its open half to FILE
//   node check.mjs give FILE OUT  puts the box's key inside that lock
//   node check.mjs send FILE NAME puts a file on this project's "runs" branch, under this run's number
//   node check.mjs send kept     sends every locked part of a file that was made here
//   node check.mjs take NAME      waits for a file there and opens it. Only the computer that made the lock can.
// BOX_KEY: 64 letters and digits (32 bytes in hex). It is never in this project.
import {spawn,spawnSync} from 'node:child_process'
import {constants,createCipheriv,createDecipheriv,generateKeyPairSync,privateDecrypt,publicEncrypt,randomBytes} from 'node:crypto'
import {appendFileSync,existsSync,mkdirSync,readdirSync,readFileSync,rmSync,writeFileSync} from 'node:fs'
import {join} from 'node:path'
const [,,job,at,to]=process.argv,PART=45e6,SMALL=20e6
const mine=join(process.env.RUNNER_TEMP||'.','mine.pem')
const {GITHUB_API_URL,GITHUB_REPOSITORY,GITHUB_RUN_ID,GITHUB_TOKEN}=process.env,headers={accept:'application/vnd.github.raw+json',authorization:'Bearer '+GITHUB_TOKEN}
const there=name=>`${GITHUB_API_URL}/repos/${GITHUB_REPOSITORY}/contents/${GITHUB_RUN_ID}/${name}`
const key=()=>{const k=process.env.BOX_KEY||'';if(!/^[\da-f]{64}$/.test(k))throw Error('BOX_KEY is missing');return Buffer.from(k,'hex')}
// AES-256-GCM: 12 bytes that differ every time, 16 bytes that prove nothing was changed, then the locked data.
const lock=data=>{const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key(),iv),body=Buffer.concat([c.update(data),c.final()]);return Buffer.concat([iv,c.getAuthTag(),body])}
const unlock=all=>{const d=createDecipheriv('aes-256-gcm',key(),all.subarray(0,12),{authTagLength:16});d.setAuthTag(all.subarray(12,28));return Buffer.concat([d.update(all.subarray(28)),d.final()])}
// The box: a list of names and sizes, then the files one after another.
function files(dir,sub=''){return readdirSync(join(dir,sub),{withFileTypes:true}).flatMap(f=>f.isDirectory()?files(dir,sub+f.name+'/'):[sub+f.name]).sort()}
if(job==='lock'){
  for(const name of readdirSync(at)){
    const dir=join(at,name),all=files(dir).map(f=>[f,readFileSync(join(dir,f))]),head=Buffer.from(JSON.stringify(all.map(([f,b])=>[f,b.length]))),size=Buffer.alloc(4)
    size.writeUInt32BE(head.length)
    const box=lock(Buffer.concat([size,head,...all.map(([,b])=>b)]))
    rmSync(join('box',name),{recursive:true,force:true});mkdirSync(join('box',name),{recursive:true})
    for(let i=0;i*PART<box.length;i++)writeFileSync(join('box',name,String(i).padStart(2,'0')),box.subarray(i*PART,(i+1)*PART))
  }
}else if(job==='open'){
  for(const name of (process.env.BOXES||'').split(' ').filter(Boolean)){
    const from=join('box',name),box=unlock(Buffer.concat(readdirSync(from).sort().map(f=>readFileSync(join(from,f))))),n=box.readUInt32BE(0)
    let i=4+n
    for(const [f,size] of JSON.parse(box.subarray(4,i))){
      if(!/^[\w .\/-]+$/.test(f)||f.split('/').includes('..'))throw Error('Bad name in the box')
      mkdirSync(join(at,f,'..'),{recursive:true});writeFileSync(join(at,f),box.subarray(i,i+size));i+=size
    }
  }
  console.log('The box is open')
}else if(job==='run'){
  // The key is taken out of the way before anything from the box runs.
  const k=key(),env={...process.env};delete env.BOX_KEY
  const [cmd,...args]=process.platform==='win32'?['pwsh','-NoProfile','-File',join(at,'windows.ps1')]:['bash',join(at,'mac.sh')]
  const child=spawn(cmd,args,{env,stdio:['ignore','pipe','pipe']});let notes='',line='',fails=0,passes=0
  child.stdout.on('data',d=>{notes+=d;line+=d;const all=line.split(/\r?\n/);line=all.pop();for(const l of all)if(/^(ok {4}|FAIL {2}|== )/.test(l)){if(l[0]==='F')fails++;if(l[0]==='o')passes++;console.log(l.replace(/[A-Za-z]:\\\S.*|\/(Users|home|private|var)\/\S.*/,'...').slice(0,160))}})
  child.stderr.on('data',d=>notes+=d)
  const keep=()=>{process.env.BOX_KEY=k.toString('hex');writeFileSync('notes.locked',lock(Buffer.from(notes)));delete process.env.BOX_KEY}
  // Kept as it goes, so a run that gets stuck still says where. A stuck run ends after 25 minutes.
  const now=setInterval(keep,10000),end=setTimeout(()=>{notes+='\nstuck: ended after 25 minutes\n';console.log('FAIL  the checks got stuck');fails++;child.kill();setTimeout(()=>{keep();process.exit(1)},3000)},1500000)
  // When the checks are over, so is this, even if something they started still holds on to the output.
  child.on('exit',code=>setTimeout(()=>{
    clearInterval(now);clearTimeout(end);keep()
    // A file made here and meant to be kept leaves only when everything passed, and only locked.
    const made=join(env.RUNNER_TEMP||'.','keep')
    if(!code&&!fails&&existsSync(made))for(const f of readdirSync(made)){
      process.env.BOX_KEY=k.toString('hex');const all=lock(readFileSync(join(made,f)));delete process.env.BOX_KEY;mkdirSync('kept',{recursive:true})
      for(let i=0;i*SMALL<all.length;i++)writeFileSync(join('kept',f+'.'+String(i).padStart(2,'0')),all.subarray(i*SMALL,(i+1)*SMALL))
    }
    console.log(`\n${passes} passed, ${fails} failed`+(code&&!fails?', and the checks stopped early':''))
    process.exit(code||fails||!passes?1:0)
  },2500))
}else if(job==='hello'){
  const {publicKey,privateKey}=generateKeyPairSync('rsa',{modulusLength:4096,publicKeyEncoding:{type:'spki',format:'pem'},privateKeyEncoding:{type:'pkcs8',format:'pem'}})
  writeFileSync(at,publicKey);writeFileSync(mine,privateKey,{mode:0o600})
}else if(job==='give')writeFileSync(to,publicEncrypt({key:readFileSync(at,'utf8'),padding:constants.RSA_PKCS1_OAEP_PADDING,oaepHash:'sha256'},key()).toString('base64')+'\n')
else if(job==='send'&&at==='kept'){
  // One after another: each one is a commit on the same branch.
  if(existsSync('kept'))for(const f of readdirSync('kept').sort()){const {status}=spawnSync(process.execPath,['check.mjs','send',join('kept',f),f],{stdio:'inherit'});if(status)process.exitCode=1}
}else if(job==='send'){
  const who={name:'HexSight',email:'355980009+Hex-Sight@users.noreply.github.com'}
  let r;for(let i=0;i<5&&!r?.ok;i++){if(i)await new Promise(d=>setTimeout(d,3000));r=await fetch(there(to),{method:'PUT',headers:{...headers,accept:'application/vnd.github+json'},body:JSON.stringify({message:'Run '+GITHUB_RUN_ID+': '+to,branch:'runs',content:readFileSync(at).toString('base64'),author:who,committer:who})})}
  if(!r.ok){console.log('::error::Not sent: '+r.status+' '+(await r.text()).slice(0,200));process.exitCode=1}
}else if(job==='take'){
  let got
  for(let i=0;i<300&&!got;i++){const r=await fetch(there(at)+'?ref=runs',{headers}).catch(()=>null);if(r?.ok)got=await r.text();else await new Promise(d=>setTimeout(d,5000))}
  if(!got)throw Error('No key came')
  const k=privateDecrypt({key:readFileSync(mine,'utf8'),padding:constants.RSA_PKCS1_OAEP_PADDING,oaepHash:'sha256'},Buffer.from(got.trim(),'base64')).toString('hex')
  rmSync(mine);console.log('::add-mask::'+k);appendFileSync(process.env.GITHUB_ENV,'BOX_KEY='+k+'\n')
}else if(job==='read'&&existsSync(at))process.stdout.write(unlock(readFileSync(at)))
else throw Error('Use: check.mjs lock, open, run, read, hello, give, send or take')
