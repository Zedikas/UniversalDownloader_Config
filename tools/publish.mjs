import fs from 'node:fs';
import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import assert from 'node:assert/strict';
const names = ['koofr','gofile','filester','imagepond','downloads','terabox'];
const domains = {terabox:'terabox.com',koofr:'koofr.net',gofile:'gofile.io',filester:'filester.me',imagepond:'imagepond.net'};
const anchor = Buffer.from('CCTs6CZ0BOpv5/UW+gy/rSnsafP49lb8wJ2QwhvEkRc=','base64');
const pub = createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),anchor]),format:'der',type:'spki'});
const source = JSON.parse(fs.readFileSync('engine-source.json'));
const integer=(n,min,max)=>Number.isSafeInteger(n)&&n>=min&&n<=max;
const key=s=>typeof s==='string'&&/^[A-Za-z0-9_-]{1,64}$/.test(s);
const keys=a=>Array.isArray(a)&&a.length<=12&&a.every(key);
const host=(h,d)=>typeof h==='string'&&/^[a-z0-9][a-z0-9.-]*$/.test(h)&&!h.includes('..')&&(h===d||h.endsWith('.'+d));
const template=s=>typeof s==='string'&&s.length<=512&&!/[{}\x00-\x1f]/.test(s.replace(/\{(?:id|root|path|page|cursor|name|file)\}/g,''));
function endpoint(e,d){
  assert(e&&host(e.host,d)&&/^\/[A-Za-z0-9_./{}-]*$/.test(e.path)&&!e.path.includes('//')&&!e.path.includes('..')&&template(e.path),'endpoint');
  assert(['GET','POST'].includes(e.method));
  for (const map of [e.query,e.body]) assert(map&&Object.keys(map).length<=16&&Object.entries(map).every(([k,v])=>key(k)&&template(v)));
  assert(e.method==='POST'||!Object.keys(e.body).length);
  assert(e.headers&&Object.keys(e.headers).length<=5&&Object.entries(e.headers).every(([k,v])=>['accept','content-type','x-requested-with','accept-language','user-agent'].includes(k.toLowerCase())&&typeof v==='string'&&v.length<=256&&!/[\x00-\x1f]/.test(v)));
}
function workflow(w,n){
  assert(w&&w.strategies.length>=1&&w.strategies.length<=2&&new Set(w.strategies).size===w.strategies.length&&w.strategies.every(s=>['native','listing'].includes(s)));
  assert(Array.isArray(w.listings)&&w.listings.length<=4&&(!w.strategies.includes('listing')||w.listings.length>0));
  assert(Array.isArray(w.resolutions)&&w.resolutions.length<=4&&typeof w.nativeDownloadFallback==='boolean');
  if(n==='filester') assert(!w.resolutions.length&&w.nativeDownloadFallback);
  for(const l of w.listings){
    endpoint(l.endpoint,domains[n]);
    if(l.sha256!==undefined)assert(keys(l.sha256),'sha256 path');
    if(l.download){endpoint(l.download,domains[n]);assert(l.download.method==='GET'&&!Object.keys(l.download.headers).length);}
    for(const k of ['entries','name','identifier','size','type','archiveName','downloadURL','totalPages','nextCursor','children','expectedCount','folderValues','fileValues'])assert(keys(l[k]),k);
    assert(l.name.length&&l.type.length&&l.fileValues.length&&l.folderValues.every(v=>!l.fileValues.includes(v)));
    assert(['json','html'].includes(l.format)&&['single','pageCount','untilEmpty','cursor'].includes(l.pagination)&&['none','embedded','identifier','path'].includes(l.traversal));
    assert(integer(l.firstPage,0,1)&&integer(l.maxPages,1,500)&&integer(l.maxFolders,1,2000));
    if(l.pagination==='pageCount')assert(l.totalPages.length);
    if(l.pagination==='cursor')assert(l.nextCursor.length);
    if(l.traversal==='embedded')assert(l.children.length);
    if(l.traversal==='identifier')assert(l.identifier.length);
    if(l.format==='html')assert(key(l.fileClass)&&(!l.folderClass||key(l.folderClass))&&l.traversal!=='embedded');
  }
  if(w.smartPolicy) {
    const p=w.smartPolicy;
    assert(Object.keys(p).length===7&&integer(p.maxParallel,1,4)&&integer(p.watchMinimumMinutes,15,1440)&&integer(p.storageReserveMB,64,4096)&&integer(p.retryCooldownSeconds,10,600)&&typeof p.verifySize==='boolean'&&integer(p.maxWatchEntries,1,100)&&integer(p.temporaryRetentionHours,6,168),'smart policy');
  }
  if(w.downloadPolicy) { const p=w.downloadPolicy; assert(integer(p.attempts,1,10)&&integer(p.timeoutSeconds,15,600)&&integer(p.retryDelaySeconds,1,30)); }
  for(const r of w.resolutions){endpoint(r.endpoint,domains[n]);assert(keys(r.result)&&r.result.length);if(r.steps){assert(Array.isArray(r.steps)&&r.steps.length<=3);for(const step of r.steps){endpoint(step.endpoint,domains[n]);assert(keys(step.capture)&&step.capture.length&&['file','cursor'].includes(step.variable));}}}
}
// Validate every required native rule against the schema shipped at bootstrap.
const defaults=JSON.parse(fs.readFileSync('providers.json'));
function native(n,r){
  if(n==='terabox'){
    assert(typeof r.enabled==='boolean'&&typeof r.browserFallback==='boolean');
    assert(integer(r.pageSize,1,100)&&integer(r.maxPages,1,5000)&&integer(r.maxFolders,1,2000)&&integer(r.scanDelayMS,0,5000));
    assert(/^\d{1,12}$/.test(r.appID));
    const params=['pageParameter','pageSizeParameter','idParameter','dirParameter','tokenParameter'].map(k=>r[k]);
    assert(params.every(key)&&new Set(params).size===params.length);
    for(const k of ['child','name','id','size','folder','path','download','more','archiveName','share','owner']){
      const a=r[k+'Keys'];assert(keys(a)&&a.length&&new Set(a).size===a.length,k);
    }
    assert(/^\/share\/[a-zA-Z0-9_-]+$/.test(r.listPath));
    for(const path of [r.apiListPath,r.downloadPath])assert(/^\/openapi\/share\/[a-zA-Z0-9_-]+$/.test(path));
    const b=r.browserSession;
    assert(Object.keys(r).length===27 && b && Object.keys(b).length===7);
    assert(typeof b.enabled==='boolean' && typeof b.sendToDownloadHost==='boolean');
    assert(['/','/login','/main','/wap/login'].includes(b.landingPath));
    assert(integer(b.loginTimeoutSeconds,15,180) && integer(b.requestTimeoutSeconds,10,120) && integer(b.linkTTLSeconds,0,1800));
    assert(b.webParameters && !Array.isArray(b.webParameters) && typeof b.webParameters==='object');
    for(const [k,v] of Object.entries(b.webParameters)){
      assert(['web','channel','clienttype','by','order'].includes(k) && key(v));
    }
    assert.deepEqual(source.terabox.workflow.strategies,['native']);
    assert(!source.terabox.workflow.resolutions.length&&!source.terabox.workflow.listings.length&&source.terabox.workflow.nativeDownloadFallback);
    return;
  }
  const base=defaults[n]; const optional=n==='filester'?['tokenFileKey','tokenValueKey','tokenServerKey','tokenSuccessKey','tokenNameKey','tokenQueryKey','downloadQueryKey','nameQueryKey']:n==='gofile'?['metadataKeys','totalPageKeys','totalCountKeys','currentPageKeys','pageSizeKeys','accountTokenKeys','cookieTokenName']:[];
  assert(r&&Object.keys(base).every(k=>Object.hasOwn(r,k))&&Object.keys(r).every(k=>Object.hasOwn(base,k)||optional.includes(k)));
  for(const [k,v] of Object.entries(r)){
    if(optional.includes(k)){assert(k.endsWith('Keys')?Array.isArray(v)&&v.length>0&&v.length<=16&&new Set(v).size===v.length&&v.every(key):key(v));continue;}
    const original=base[k];
    if(Array.isArray(original)){
      assert(Array.isArray(v)&&v.length>0&&v.length<=16&&new Set(v).size===v.length);
      assert(k==='shareHosts'?v.every(h=>host(h,domains[n]))&&v.includes(domains[n]):v.every(key));
    }else if(typeof original==='number'){
      const bounds={maxPages:[1,5000],attempts:[1,10],fastAttempts:[1,10],firstDelayMS:[0,30000],retryDelayMS:[0,30000],scanDelayMS:[0,30000],emptyPageLimit:[1,10],timeoutSeconds:[15,600],retryDelaySeconds:[1,30]};
      assert(bounds[k]&&integer(v,...bounds[k]),k);
    }else if(original.startsWith('/')){
      assert(typeof v==='string'&&v.length<=256&&!v.includes('//')&&!v.includes('..')&&!v.includes('/./'));
      let clean=v;
      for(const token of ['{id}','{name}'])if(original.includes(token)){assert(v.split(token).length===2);clean=clean.replace(token,'x');}
      assert(/^\/[A-Za-z0-9_./-]+$/.test(clean));
      if(original.endsWith('/'))assert(v.endsWith('/'));
    }else assert(key(v),k);
  }
  if(n==='gofile')assert(r.pageParameter!==r.pageSizeParameter);
  if(n==='filester')assert(/^h[1-6]$/.test(r.headingTag));
}
assert(Object.keys(source).length===names.length);
for(const n of names){
  const p=source[n];assert(p&&p.provider===n&&p.engine===1&&integer(p.revision,1,Number.MAX_SAFE_INTEGER));
  assert(Object.keys(p).every(k=>['provider','engine','revision',n,'workflow'].includes(k)));
  native(n,p[n]);if(n!=='downloads')workflow(p.workflow,n);else assert(!p.workflow);
}
const previous=fs.existsSync('engine.json')?JSON.parse(fs.readFileSync('engine.json')):{};
const canonical=(v)=>JSON.stringify(v,(_k,x)=>x&&typeof x==='object'&&!Array.isArray(x)?Object.fromEntries(Object.keys(x).sort().map(k=>[k,x[k]])):x);
let changed=[];
for(const n of names){
  if(previous[n]){
    const old=Buffer.from(previous[n].payload,'base64');
    assert(verify(null,old,pub,Buffer.from(previous[n].signature,'base64')),'previous signature');
    const before=JSON.parse(old);assert(before.provider===n&&source[n].revision>=before.revision,'revision downgrade');
    if(source[n].revision===before.revision){assert(canonical(source[n])===canonical(before),'increment revision for changes');continue;}
  }
  changed.push(n);
}
if(process.argv.includes('--check')){console.log('All provider recipes and revisions validated.');process.exit(0);}
const privateKey=createPrivateKey({key:Buffer.from(process.env.PROVIDER_SIGNING_KEY_PKCS8||'','base64'),format:'der',type:'pkcs8'});
assert(createPublicKey(privateKey).export({format:'der',type:'spki'}).equals(pub.export({format:'der',type:'spki'})),'signing key mismatch');
for(const n of changed){
  const payload=Buffer.from(canonical(source[n]));assert(payload.length<=65536);
  const signature=sign(null,payload,privateKey);assert(verify(null,payload,pub,signature));
  previous[n]={payload:payload.toString('base64'),signature:signature.toString('base64')};
}
fs.writeFileSync('engine.json',JSON.stringify(previous,null,2)+'\n');
console.log('Signed changed providers:',changed.join(', ')||'none');
