import commandCenter from './command-center.js';
import commandCenterPage from './command-center-page.js';
import {createHmac,timingSafeEqual,randomBytes,createHash} from 'node:crypto';
import {manageN8n} from './n8n-management.js';
import mcpHandler, {mcpConfigurationStatus,mcpOAuthStatus} from './mcp.js';
import ghlMcpHandler from './ghl-mcp.js';
const equal=(a,b)=>typeof a==='string'&&typeof b==='string'&&a.length===b.length&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
const sign=s=>createHmac('sha256',process.env.SESSION_SECRET).update(s).digest('hex');
const send=(res,status,body)=>{res.statusCode=status;res.setHeader('Content-Type','application/json');res.setHeader('Cache-Control','no-store');res.end(JSON.stringify(body));};
async function db(path,method='GET',body){const r=await fetch(process.env.SUPABASE_URL+'/rest/v1/'+path,{method,headers:{apikey:process.env.SUPABASE_SERVICE_ROLE_KEY,Authorization:'Bearer '+process.env.SUPABASE_SERVICE_ROLE_KEY,'Content-Type':'application/json',Prefer:'return=representation'},body:body?JSON.stringify(body):undefined});if(!r.ok)throw new Error('Data service unavailable');return r.status===204?[]:r.json()}
function session(req){try{const value=(req.headers.cookie||'').split('; ').find(x=>x.startsWith('ls_session='))?.slice(11);const [b,s]=value.split('.');if(!equal(s,sign(b)))return null;const p=JSON.parse(Buffer.from(b,'base64url'));return p.exp>Date.now()?p:null}catch{return null}}
const sha=d=>createHash('sha256').update(JSON.stringify(d)).digest('hex');
const statuses=['approved','rejected','revision_requested'];

/* n8n credentials are server-only. Never proxy arbitrary URLs, nodes, or credential payloads. */
async function n8nGet(resource,query=''){
 const base=process.env.N8N_BASE_URL?.trim();
 const key=process.env.N8N_API_KEY?.trim();
 if(!base||!key)return {error:'n8n API is not configured in Vercel.',status:503};
 let url;
 try{
  const origin=new URL(base);
  if(origin.protocol!=='https:'||origin.username||origin.password||origin.pathname!=='/'||origin.search||origin.hash)throw new Error('Invalid URL');
  url=new URL('/api/v1/'+resource+query,origin.origin);
 }catch{return {error:'N8N_BASE_URL must be the HTTPS n8n workspace origin (no path).',status:503}}
 try{
  const response=await fetch(url,{method:'GET',headers:{'X-N8N-API-KEY':key,Accept:'application/json'},signal:AbortSignal.timeout(12000),redirect:'error',cache:'no-store'});
  if(response.status===401||response.status===403)return {error:'n8n rejected the API key or its permissions.',status:502};
  if(!response.ok)return {error:'n8n API request failed (HTTP '+response.status+').',status:502};
  return {data:await response.json(),status:200};
 }catch{return {error:'Could not reach n8n. Check the workspace URL and network access.',status:502}}
}

export default async function handler(req,res){
try{
// Some Vercel configurations route /api/mcp and OAuth discovery to the dashboard
// entrypoint. Dispatch before reviewer session checks; MCP applies its own OAuth.
const route=new URL(req.url,'http://local');
if(['/command-center','/command-center.html','/api/command-center-page'].includes(route.pathname)||route.searchParams.get('action')==='command_center_page')return commandCenterPage(req,res);
if(route.pathname==='/api/command-center'||route.searchParams.get('cc')==='1')return commandCenter(req,res);
if(route.pathname==='/api/ghl-mcp')return ghlMcpHandler(req,res);
if(route.pathname==='/.well-known/oauth-authorization-server/ghl'){req.url='/api/ghl-mcp?mode=oauth_metadata';return ghlMcpHandler(req,res);}
if(route.pathname==='/.well-known/oauth-protected-resource/api/ghl-mcp'){req.url='/api/ghl-mcp?mode=protected_metadata';return ghlMcpHandler(req,res);}
const discovery=route.pathname==='/.well-known/oauth-authorization-server'?'oauth_metadata':
  (route.pathname==='/.well-known/oauth-protected-resource'||route.pathname==='/.well-known/oauth-protected-resource/api/mcp')?'protected_metadata':null;
if(discovery){
 req.url='/api/mcp?mode='+discovery;
 return mcpHandler(req,res);
}
if(route.pathname==='/api/mcp'||['oauth_metadata','protected_metadata','register','authorize','token'].includes(route.searchParams.get('mode'))){
 return mcpHandler(req,res);
}
const action=new URL(req.url,'http://local').searchParams.get('action')||'list';
if(action==='health')return send(res,200,{configured:!!(process.env.SUPABASE_URL&&process.env.SUPABASE_SERVICE_ROLE_KEY&&process.env.SESSION_SECRET&&process.env.REVIEW_PASSWORD&&process.env.INGEST_TOKEN)});
if(!process.env.SUPABASE_URL||!process.env.SUPABASE_SERVICE_ROLE_KEY||!process.env.SESSION_SECRET)return send(res,503,{error:'Live service is not configured. Use the explicitly labelled demo or complete server setup.'});
const method=req.method;let b=req.body;if(typeof b==='string')b=JSON.parse(b);b=b||{};
if(method==='POST'&&action!=='ingest'&&req.headers.origin&&req.headers.origin!==new URL(req.url,'https://'+req.headers.host).origin && req.headers.origin!=='https://'+req.headers.host && req.headers.origin!=='http://'+req.headers.host)return send(res,403,{error:'Origin mismatch'});
if(action==='login'&&method==='POST'){
 if(!process.env.REVIEW_PASSWORD||!equal(b.password,process.env.REVIEW_PASSWORD))return send(res,401,{error:'Incorrect password'});
 const token=Buffer.from(JSON.stringify({reviewer:'Bent',exp:Date.now()+8*3600000,csrf:randomBytes(24).toString('hex')})).toString('base64url');res.setHeader('Set-Cookie',`ls_session=${token}.${sign(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${process.env.NODE_ENV==='production'?'; Secure':''}`);return send(res,200,{ok:true});
}
if(action==='ingest'&&method==='POST'){
 if(!process.env.INGEST_TOKEN||!equal(req.headers.authorization,'Bearer '+process.env.INGEST_TOKEN))return send(res,401,{error:'Unauthorized'});
 if(!b.campaignId||!b.developmentId||!b.developmentName||!Array.isArray(b.assets)||!b.assets.length)return send(res,400,{error:'campaignId, developmentId, developmentName and nonempty assets required'});
 if(b.assets.length>30||new Set(b.assets.map(a=>a.id)).size!==b.assets.length||b.assets.some(a=>!a.id||!['copy','video','landing','social','images'].includes(a.type)))return send(res,400,{error:'Asset IDs must be unique and types supported'});
 const assets=b.assets.map(a=>({id:String(a.id),type:a.type,title:String(a.title||a.type),text:String(a.text||''),url:String(a.url||''),status:'pending',note:''}));
 const content={developmentId:String(b.developmentId),developmentName:String(b.developmentName),assets:assets.map(({status,note,...a})=>a)};const contentHash=sha(content);const id=String(b.campaignId);const old=(await db('ls_campaigns?id=eq.'+encodeURIComponent(id)))[0];
 if(old&&old.content_hash===contentHash)return send(res,200,{id,unchanged:true,revision:old.revision,contentHash});
 const row={id,development_id:String(b.developmentId),name:String(b.developmentName),content_hash:contentHash,revision:old?old.revision+1:1,assets,history:[...(old?.history||[]),{at:new Date().toISOString(),actor:'n8n',action:'Content submitted; approvals reset',hash:contentHash}],updated_at:new Date().toISOString()};
 if(old){const rows=await db('ls_campaigns?id=eq.'+encodeURIComponent(id)+'&revision=eq.'+old.revision,'PATCH',row);if(!rows.length)return send(res,409,{error:'Content changed concurrently; retry ingest'});}else await db('ls_campaigns','POST',row);
 return send(res,200,{id,revision:row.revision,contentHash});
}
if(action==='package_register'&&method==='POST'){
 if(!process.env.INGEST_TOKEN||!equal(req.headers.authorization,'Bearer '+process.env.INGEST_TOKEN))return send(res,401,{error:'Unauthorized'});
 const p=b.payload,m=b.mediaManifest;
 if(!b.campaignId||!b.developmentId||!b.contentHash||!Number.isInteger(b.campaignRevision)||!p||p.draft!==false||p.autoPublish!==true||!Array.isArray(p.providers)||p.providers.length!==1||!['facebook','instagram','tiktok'].includes(p.providers[0]?.network)||typeof p.text!=='string'||!p.text.trim()||!p.publicationDate?.dateTime||p.publicationDate.timezone!=='Europe/Oslo'||!Array.isArray(p.media)||!p.media.length||!Array.isArray(m)||m.length!==p.media.length||m.some((x,i)=>x.position!==i||x.normalizedUrl!==p.media[i]||!/^https:\/\//.test(x.normalizedUrl)||!Array.isArray(x.sourceFileIds)||!x.sourceFileIds.length))return send(res,400,{error:'Invalid package'});
 const c=(await db('ls_campaigns?id=eq.'+encodeURIComponent(b.campaignId)))[0];
 if(!c||c.development_id!==b.developmentId||c.content_hash!==b.contentHash||c.revision!==b.campaignRevision)return send(res,409,{error:'Stale campaign'});
 const canon=v=>Array.isArray(v)?v.map(canon):v&&typeof v==='object'?Object.fromEntries(Object.keys(v).sort().map(k=>[k,canon(v[k])])):v;
 const hash=sha(canon({payload:p,mediaManifest:m}));
 const row={campaign_id:c.id,development_id:c.development_id,content_hash:c.content_hash,campaign_revision:c.revision,package_hash:hash,payload:p,media_manifest:m};
 const filter='ls_exact_packages?campaign_id=eq.'+encodeURIComponent(c.id)+'&campaign_revision=eq.'+c.revision+'&package_hash=eq.'+hash;
 let existing=(await db(filter))[0];if(!existing){try{existing=(await db('ls_exact_packages','POST',row))[0]}catch{existing=(await db(filter))[0];if(!existing)throw Error('Package registration failed')}}
 return send(res,200,{packageId:existing.id,packageHash:hash,publicationAllowed:false});
}
if(action==='package_verified'&&method==='GET'){
 if(!process.env.INGEST_TOKEN||!equal(req.headers.authorization,'Bearer '+process.env.INGEST_TOKEN))return send(res,401,{error:'Unauthorized'});
 const id=route.searchParams.get('id')||'';
 if(!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id))return send(res,400,{error:'Invalid package ID'});
 const p=(await db('ls_exact_packages?id=eq.'+id+'&select=*,ls_exact_package_decisions(*)'))[0];
 if(!p)return send(res,404,{error:'Package not found'});
 const c=(await db('ls_campaigns?id=eq.'+encodeURIComponent(p.campaign_id)))[0];
 const canon=v=>Array.isArray(v)?v.map(canon):v&&typeof v==='object'?Object.fromEntries(Object.keys(v).sort().map(k=>[k,canon(v[k])])):v;
 const hash=sha(canon({payload:p.payload,mediaManifest:p.media_manifest}));
 const d=Array.isArray(p.ls_exact_package_decisions)?p.ls_exact_package_decisions[0]:p.ls_exact_package_decisions;
 const current=!!c&&c.revision===p.campaign_revision&&c.content_hash===p.content_hash&&c.development_id===p.development_id&&hash===p.package_hash&&Array.isArray(c.assets)&&c.assets.length>0&&c.assets.every(a=>a.status==='approved');
 const approved=current&&d?.reviewer==='Bent'&&!!d.approved_at;
 return send(res,200,{packageId:p.id,packageHash:p.package_hash,campaignId:p.campaign_id,developmentId:p.development_id,contentHash:p.content_hash,campaignRevision:p.campaign_revision,approvalVerified:approved,approvalStatus:!current?'stale':approved?'approved':'pending',approvalDecision:approved?{reviewerId:d.reviewer,approvedAt:d.approved_at}:null,payload:approved?p.payload:null,mediaManifest:approved?p.media_manifest:null,publicationAllowed:false});
}
if(action==='verified'&&method==='GET'){
 if(!process.env.INGEST_TOKEN||!equal(req.headers.authorization,'Bearer '+process.env.INGEST_TOKEN))return send(res,401,{error:'Unauthorized'});
 const q=new URL(req.url,'http://local').searchParams;const row=(await db('ls_campaigns?id=eq.'+encodeURIComponent(q.get('id')||'')))[0];if(!row)return send(res,404,{error:'Campaign not found'});
 const approved=row.assets.length>0&&row.assets.every(a=>a.status==='approved');const last=[...row.history].reverse().find(e=>e.hash===row.content_hash&&e.action==='approved');
 return send(res,200,{campaignId:row.id,developmentId:row.development_id,contentHash:row.content_hash,revision:row.revision,approvalStatus:approved?'approved':'pending',approvalVerified:approved,publicationAllowed:false,approvalDecision:{status:approved?'approved':'pending',reviewerId:approved?last?.actor:null,approvedAt:approved?last?.at:null,contentHash:row.content_hash},assets:row.assets,nextAction:'WORKFLOW_4_MUST_VERIFY_CURRENT_CONTENT_HASH'});
}
const user=session(req);if(!user)return send(res,401,{error:'Sign in required'});
if(action==='package_list'&&method==='GET'){
 const id=route.searchParams.get('id')||'';const c=(await db('ls_campaigns?id=eq.'+encodeURIComponent(id)))[0];if(!c)return send(res,404,{error:'Campaign not found'});
 const packages=await db('ls_exact_packages?campaign_id=eq.'+encodeURIComponent(id)+'&campaign_revision=eq.'+c.revision+'&select=*,ls_exact_package_decisions(*)');
 return send(res,200,{packages,revision:c.revision});
}
if(action==='package_approve'&&method==='POST'){
 if(!equal(req.headers['x-csrf-token'],user.csrf))return send(res,403,{error:'Refresh session'});
 if(!b.packageId||!b.packageHash||!Number.isInteger(b.revision))return send(res,400,{error:'Invalid approval'});
 const result=await db('rpc/ls_review_exact_package','POST',{p_id:b.packageId,p_hash:b.packageHash,p_revision:b.revision,p_reviewer:user.reviewer});
 return send(res,200,result);
}
// Reviewer-only diagnostics: statuses only; never send secrets or values.
if(action==='mcp_diagnostics'&&method==='GET')return send(res,200,mcpConfigurationStatus());
if(action==='mcp_oauth_diagnostics'&&method==='GET')return send(res,200,await mcpOAuthStatus());
if(['n8n_deploy_plan','n8n_deploy_apply'].includes(action))return manageN8n(req,res,action,b,user.csrf);
if(action==='logout'&&method==='POST'){res.setHeader('Set-Cookie','ls_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');return send(res,200,{ok:true});}
if(action==='n8n_inspect'&&method==='GET'){
 const id=new URL(req.url,'http://local').searchParams.get('id')||'';
 if(!/^[A-Za-z0-9_-]{1,100}$/.test(id))return send(res,400,{error:'Invalid workflow ID.'});
 const result=await n8nGet('workflows/'+id);
 if(result.error)return send(res,result.status,{error:result.error});
 const w=result.data?.data&&typeof result.data.data==='object'?result.data.data:result.data;
 if(!w||!Array.isArray(w.nodes))return send(res,502,{error:'n8n returned an unexpected workflow format.'});
 // Deliberately exclude parameters, credentials, static data, pinned data, webhook URLs and execution payloads.
 const nodes=w.nodes.slice(0,300).map(n=>({
  id:String(n.id||'').slice(0,120),name:String(n.name||'Unnamed node').slice(0,200),
  type:String(n.type||'unknown').slice(0,200),disabled:!!n.disabled,
  typeVersion:Number.isFinite(n.typeVersion)?n.typeVersion:null
 }));
 const connections=[];
 const all=w.connections&&typeof w.connections==='object'?w.connections:{};
 for(const [from,groups] of Object.entries(all)){
  if(!groups||typeof groups!=='object')continue;
  for(const [output,ports] of Object.entries(groups)){
   if(!Array.isArray(ports))continue;
   for(let portIndex=0;portIndex<ports.length;portIndex++){
    if(!Array.isArray(ports[portIndex]))continue;
    for(const edge of ports[portIndex]){
     if(connections.length>=1000)break;
     if(edge&&typeof edge.node==='string')connections.push({
      from:String(from).slice(0,200),to:edge.node.slice(0,200),
      output:String(output).slice(0,60),outputIndex:portIndex,
      input:String(edge.type||'main').slice(0,60),inputIndex:Number.isInteger(edge.index)?edge.index:0
     });
    }
   }
  }
 }
 return send(res,200,{inspection:{
  id:String(w.id||id),name:String(w.name||'Untitled workflow').slice(0,200),
  active:!!w.active,updatedAt:w.updatedAt||null,
  nodeCount:w.nodes.length,nodes,connections,
  truncated:w.nodes.length>nodes.length||connections.length>=1000,
  scope:'Diagnostic metadata only. This is NOT a restorable workflow backup.'
 }});
}
if(method==='GET'&&['n8n_status','n8n_workflows','n8n_executions'].includes(action)){
 const resource=action==='n8n_executions'?'executions':'workflows';
 const query=action==='n8n_status'?'?limit=1':action==='n8n_executions'?'?limit=100&includeData=false':'?limit=100';
 const result=await n8nGet(resource,query);
 if(result.error)return send(res,result.status,{connected:false,error:result.error});
 if(action==='n8n_status')return send(res,200,{connected:true,configured:true});
 if(action==='n8n_workflows'){
  const data=result.data||{};
  return send(res,200,{connected:true,workflows:(Array.isArray(data.data)?data.data:[]).map(w=>({id:String(w.id),name:String(w.name||'Untitled workflow'),active:!!w.active,updatedAt:w.updatedAt||null,createdAt:w.createdAt||null})),hasMore:!!data.nextCursor});
 }
 const data=result.data||{};
 return send(res,200,{connected:true,executions:(Array.isArray(data.data)?data.data:[]).map(e=>({id:String(e.id),workflowId:String(e.workflowId||''),status:String(e.status||'unknown'),startedAt:e.startedAt||null,stoppedAt:e.stoppedAt||null,finished:!!e.finished})),hasMore:!!data.nextCursor});
}
if(action==='list'&&method==='GET')return send(res,200,{reviewer:user.reviewer,csrf:user.csrf,campaigns:await db('ls_campaigns?order=updated_at.desc')});
if(action==='decision'&&method==='POST'){
 if(!equal(req.headers['x-csrf-token'],user.csrf))return send(res,403,{error:'Refresh your session'});
 if(!statuses.includes(b.status)||!b.id||!Number.isInteger(b.revision))return send(res,400,{error:'Invalid decision'});
 if(b.status!=='approved'&&!String(b.note||'').trim())return send(res,400,{error:'A reason is required'});
 const row=(await db('ls_campaigns?id=eq.'+encodeURIComponent(b.id)))[0];if(!row)return send(res,404,{error:'Campaign not found'});if(row.revision!==b.revision)return send(res,409,{error:'This content changed. Refresh before deciding.'});
 const target=row.assets.filter(a=>b.assetId==='all'||a.id===b.assetId);if(!target.length)return send(res,400,{error:'Asset not found'});
 if(b.status==='approved'&&target.some(a=>['video','landing','images'].includes(a.type)&&!/^https:\/\//.test(a.url)))return send(res,400,{error:'Media and landing-page assets need an HTTPS review URL before approval'});
 const at=new Date().toISOString();const assets=row.assets.map(a=>target.includes(a)?{...a,status:b.status,note:String(b.note||'').slice(0,4000),reviewer:user.reviewer,decidedAt:at}:a);
 const change={assets,revision:row.revision+1,updated_at:at,history:[...row.history,{at,actor:user.reviewer,action:b.status,assetId:b.assetId,note:String(b.note||'').slice(0,4000),hash:row.content_hash}]};
 const rows=await db('ls_campaigns?id=eq.'+encodeURIComponent(row.id)+'&revision=eq.'+row.revision,'PATCH',change);if(!rows.length)return send(res,409,{error:'Another review was saved. Refresh.'});return send(res,200,{campaign:rows[0]});
}
return send(res,404,{error:'Unknown action'});
}catch(e){return send(res,500,{error:'Request could not be completed. Check server configuration and retry.'})}
}
// n8n reads the authoritative record through its own service-token route, never browser-submitted approval flags.
