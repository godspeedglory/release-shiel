export const files=['gate-decision.json','trivy-report.json','sbom.json','opa-report.json','pipeline-overview.png','pipeline-stages.png'];
export const levels=['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'];
export function normalize(g,t,s,o){
 if(!Array.isArray(t.Results)||!Array.isArray(s.components)||!Array.isArray(o.violations)||!['ALLOWED','BLOCKED'].includes(g.decision)) throw Error('Некорректная структура отчётов');
 const vulnerabilities=t.Results.flatMap(r=>(r.Vulnerabilities||[]).map(v=>({...v,target:r.Target})));
 const counts=Object.fromEntries(levels.map(l=>[l,0])); for(const v of vulnerabilities) counts[levels.includes(v.Severity)?v.Severity:'UNKNOWN']++;
 const digest=s.metadata?.properties?.find(p=>p.name==='release-shield:image_digest')?.value;
 const repos=(t.Metadata?.RepoDigests||[]).map(x=>x.split('@').pop());
 const gateDigest=g.release?.digest||g.release?.image_digest||g.image_digest;
 const match=!!digest&&!!o.image_digest&&repos.length>0&&digest===o.image_digest&&repos.includes(digest)&&(!gateDigest||gateDigest===digest);
 const consistent=g.summary?.high_vulnerabilities===counts.HIGH&&g.summary?.critical_vulnerabilities===counts.CRITICAL&&g.summary?.opa_violations===o.violations.length&&g.deploy_allowed===(g.decision==='ALLOWED');
 return {g,t,s,o,vulnerabilities,counts,digest,repos,gateDigest,match,consistent};
}
export function diff(a,b){const key=x=>[x.type,x.group||'',x.name].join('|');const group=xs=>{const m=new Map();for(const x of xs){const k=key(x);if(!m.has(k))m.set(k,[]);m.get(k).push(x.version||'—')}return m};const x=group(a),y=group(b);return [...new Set([...x.keys(),...y.keys()])].map(k=>{const before=x.get(k)?.sort().join(', '),after=y.get(k)?.sort().join(', ');return {name:k.split('|').pop(),key:k,before,after,status:!before?'Добавлено':!after?'Удалено':before!==after?'Изменено':'Без изменений'}})}
export async function loadRelease(id){const base=import.meta.env.BASE_URL+'reports/'+id+'/';const entries=await Promise.all((id==='ALLOWED'?[...files.slice(0,4),'pytest.xml','coverage.xml','image-digest.txt']:files).map(async name=>{const res=await fetch(base+name);if(!res.ok)throw Error(name+': HTTP '+res.status);const bytes=await res.arrayBuffer();const hash=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join('');return {name,hash,url:base+name,data:name.endsWith('.json')?JSON.parse(new TextDecoder().decode(bytes)):name.endsWith('.xml')||name.endsWith('.txt')?new TextDecoder().decode(bytes):null}}));return {...normalize(...entries.slice(0,4).map(x=>x.data)),entries,id};}
export function graph(s){const nodes=new Map((s.components||[]).map(c=>[c['bom-ref'],c]));const root=s.metadata?.component;if(root?.['bom-ref'])nodes.set(root['bom-ref'],root);const edges=(s.dependencies||[]).flatMap(d=>(d.dependsOn||[]).map(to=>({from:d.ref,to})));for(const e of edges)for(const ref of [e.from,e.to])if(!nodes.has(ref))nodes.set(ref,{name:ref,type:'unknown'});return {nodes,edges};}
export function category(c){return c.purl?.startsWith('pkg:pypi/')?'Python':c.purl?.startsWith('pkg:deb/')?'OS':'Другие';}
