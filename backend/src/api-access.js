import {createHash,timingSafeEqual} from 'node:crypto';

const identifier=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/;
const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i;
const digest=x=>createHash('sha256').update(x).digest();
const permissions=new Set(['runs:read','runs:submit','mobile:read','mobile:submit','farm:read','usage:read','account:erasure']);
export class AccessError extends Error {
 constructor(status,code){super(code);this.status=status;this.code=code;}
}
export function indexProductGrants(grants, {allowEmpty = false} = {}) {
 if (!Array.isArray(grants) || (!allowEmpty && grants.length === 0) || grants.length > 10000) {
  throw Error('Trusted Identity configuration required');
 }
 const users = new Map();
 for (const g of grants) {
  if (!uuid.test(g?.userId??'') || !identifier.test(g?.tenantId??'') || users.has(g.userId) ||
      !Array.isArray(g.projects) || g.projects.length > 500 || g.projects.some(p=>!identifier.test(p)) ||
      new Set(g.projects).size!==g.projects.length || !Array.isArray(g.permissions) ||
      g.permissions.some(p=>!permissions.has(p)) ||
      typeof g.requireMfa!=='boolean') throw Error('Invalid product access grant');
  const {userId,tenantId,projects,permissions:allowed,requireMfa} = g;
  users.set(userId,{userId,tenantId,projects:[...projects],permissions:[...allowed],requireMfa});
 }
 return users;
}
const lifecycleTimestamp=/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|([+-])(\d{2}):(\d{2}))$/;
function providerTimestamp(value){
 if(value===undefined||value===null)return null;
 const match=typeof value==='string'&&lifecycleTimestamp.exec(value);
 if(!match)throw new AccessError(503,'IDENTITY_UNAVAILABLE');
 const [year,month,day,hour,minute,second]=match.slice(1,7).map(Number);
 const leap=year%4===0&&(year%100!==0||year%400===0);
 const days=[31,leap?29:28,31,30,31,30,31,31,30,31,30,31];
 if(year===0||month<1||month>12||day<1||day>days[month-1]||hour>23||minute>59||second>59||
    (match[8]!=='Z'&&(Number(match[10])>23||Number(match[11])>59)))throw new AccessError(503,'IDENTITY_UNAVAILABLE');
 const time=Date.parse(value);
 if(!Number.isFinite(time))throw new AccessError(503,'IDENTITY_UNAVAILABLE');
 // Round positive fractional milliseconds upward to avoid early ban expiry.
 return time+(match[7]?.slice(3).split('').some(d=>d!=='0')?1:0);
}

// Product permissions come from operator configuration, never user metadata.
// Identity remains the embedded authentication component; the product uses
// its existing shared Supabase account authority, with no new auth service.
export function createApiAccess({mode='local',localToken,host='127.0.0.1',identityOrigin,publishableKey,grants=[],loadGrants,requireSessionId=false,request=fetch,now=Date.now}={}){
 if(!['local','identity'].includes(mode)||!['127.0.0.1','localhost','::1'].includes(host))throw Error('API requires a loopback listener and explicit authentication mode');
 if(requireSessionId&&(mode!=='identity'||typeof loadGrants!=='function'))throw Error('Session revocation requires managed Identity grants');
 if(mode==='local'){
  if (loadGrants !== undefined) throw Error('Managed grants require Identity mode');
  if(typeof localToken!=='string'||localToken.length<24||localToken.length>8192)throw Error('Strong local token required');
  const expected=digest(localToken);
  return {mode,async authenticate(header){
   if(typeof header!=='string'||!header.startsWith('Bearer ')||header.length>8200||!timingSafeEqual(digest(header.slice(7)),expected))throw new AccessError(401,'UNAUTHORIZED');
   return {tenantId:'local',userId:'local',projects:null,permissions:[...permissions],local:true};
  }};
 }
 const origin=new URL(identityOrigin);
 if(origin.protocol!=='https:'||origin.username||origin.password||origin.pathname!=='/'||origin.search||origin.hash||typeof publishableKey!=='string'||publishableKey.length<16||publishableKey.length>8192||typeof request!=='function')throw Error('Trusted Identity configuration required');
 if (loadGrants !== undefined && (typeof loadGrants !== 'function' || !Array.isArray(grants) || grants.length)) {
  throw Error('Choose one grant source');
 }
 const users = loadGrants ? null : indexProductGrants(grants);
 return {mode,async authenticate(header){
  if(typeof header!=='string'||!/^Bearer [A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(header)||header.length>8200)throw new AccessError(401,'UNAUTHORIZED');
  const token=header.slice(7);
  let claims;
  try{claims=JSON.parse(Buffer.from(token.split('.')[1],'base64url').toString('utf8'));if(!claims||typeof claims!=='object'||Array.isArray(claims))throw Error('Invalid claims');}catch{throw new AccessError(401,'UNAUTHORIZED');}
  // These restrictions do not verify a signature. The provider below must
  // validate this exact token before any claim is used for authorization.
  if(claims.iss!==origin.origin+'/auth/v1'||claims.aud!=='authenticated'||claims.role!=='authenticated'||Object.hasOwn(claims,'client_id')||!uuid.test(claims.sub??'')||!Number.isSafeInteger(claims.exp)||claims.exp*1000<=now()||(claims.nbf!==undefined&&(!Number.isSafeInteger(claims.nbf)||claims.nbf*1000>now())))throw new AccessError(401,'UNAUTHORIZED');
  if(claims.is_anonymous!==undefined&&claims.is_anonymous!==false)throw new AccessError(401,'UNAUTHORIZED');
  if(requireSessionId&&(typeof claims.session_id!=='string'||!uuid.test(claims.session_id)))throw new AccessError(401,'UNAUTHORIZED');
  let response,user;
  try{
   response=await request(origin.origin+'/auth/v1/user',{headers:{authorization:header,apikey:publishableKey},redirect:'error',signal:AbortSignal.timeout(5000)});
   if(!response.ok){if(response.status===401||response.status===403)throw new AccessError(401,'UNAUTHORIZED');throw Error('Provider unavailable');}
   if(!response.body)throw Error('Provider response missing');
   const reader=response.body.getReader(),chunks=[];let bytes=0;
   try{while(true){const {done,value}=await reader.read();if(done)break;bytes+=value.byteLength;if(bytes>65536)throw Error('Provider response limit');chunks.push(Buffer.from(value));}}
   finally{await reader.cancel().catch(()=>{});reader.releaseLock();}
   user=JSON.parse(Buffer.concat(chunks).toString('utf8'));
  }catch(e){if(e instanceof AccessError)throw e;throw new AccessError(503,'IDENTITY_UNAVAILABLE');}
  if(user?.id!==claims.sub||!user.email_confirmed_at||!user.email)throw new AccessError(401,'UNAUTHORIZED');
  if(user.is_anonymous!==undefined&&user.is_anonymous!==false)throw new AccessError(401,'UNAUTHORIZED');
  const deletedAt=providerTimestamp(user.deleted_at);
  const bannedUntil=providerTimestamp(user.banned_until);
  if(deletedAt!==null||(bannedUntil!==null&&bannedUntil>now()))throw new AccessError(401,'UNAUTHORIZED');
  // Match Identity's account-session assurance profile after the provider has
  // authenticated the exact token and confirmed its subject.
  const {aal,amr}=claims;
  if((aal!=='aal1'&&aal!=='aal2')||!Array.isArray(amr)||amr.length>32||
     amr.some(method=>!method||typeof method!=='object'||Array.isArray(method))){
   throw new AccessError(401,'UNAUTHORIZED');
  }
  if(user.factors!=null&&!Array.isArray(user.factors))throw new AccessError(503,'IDENTITY_UNAVAILABLE');
  const requiresTotp=user.factors?.some(factor=>factor?.factor_type==='totp'&&factor.status==='verified');
  const grant = (loadGrants ? await loadGrants() : users).get(user.id);
  if (claims.exp * 1000 <= now()) throw new AccessError(401,'UNAUTHORIZED');
  if(!grant||((grant.requireMfa||requiresTotp)&&aal!=='aal2'))throw new AccessError(403,'ACCESS_DENIED');
  const sessionSha256=requireSessionId?
   digest(JSON.stringify([user.id.toLowerCase(),claims.session_id.toLowerCase()])).toString('hex'):undefined;
  return {...structuredClone(grant),expiresAt:claims.exp*1000,local:false,...(loadGrants ? {aal2:aal==='aal2'} : {}),
   ...(sessionSha256?{sessionSha256}:{})};
 }};
}
export function requirePermission(principal,permission,project){
 if(!principal?.permissions?.includes(permission)||(project!==undefined&&principal.projects!==null&&!principal.projects?.includes(project)))throw new AccessError(403,'ACCESS_DENIED');
}
