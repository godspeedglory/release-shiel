import DemoAnalytics from './DemoAnalytics.jsx';
import GuardianHistory from './GuardianHistory.jsx';
import React,{useEffect,useState} from 'react';
import {levels} from './data.js';
import './live.css';
import {Demo,Rollback,Guardian,Advisor,Status} from './ReportViews.jsx';
const names=['gate-decision.json','trivy-report.json','sbom.json','opa-report.json','predeploy-report.json','guardian-report.json','advisor-report.json','rollback-report.json','guardian-trivy-report.json'];
const path=(id,n)=>`/api/pipelines/${id}/artifacts/${n}`;
async function get(url){const r=await fetch(url);if(!r.ok)throw Error(`HTTP ${r.status}`);return r.json()}
const vulns=p=>Array.isArray(p?.reports?.[1]?.Results)?p.reports[1].Results.flatMap(x=>x.Vulnerabilities||[]):null;
const decision=p=>p?.reports?.[0]?.decision||'UNKNOWN';
const count=(p,l)=>vulns(p)?.filter(v=>(levels.includes(v.Severity)?v.Severity:'UNKNOWN')===l).length??'—';
function Panel({title,children}){return <section className="panel"><h2>{title}</h2>{children}</section>}
function Table({heads,rows}){return <div className="tablewrap"><table><thead><tr>{heads.map(h=><th key={h}>{h}</th>)}</tr></thead><tbody>{rows.map((r,i)=><tr key={i}>{r.map((v,j)=><td key={j}>{v}</td>)}</tr>)}</tbody></table></div>}
function Trust({r,p}){if(!r||r.error)return <p>Отчёт пока недоступен.</p>;const mismatch=p&&(String(p.id)!==String(r.pipeline_id)||p.sha!==r.commit_sha||(p.reports?.[0]?.release?.digest&&p.reports[0].release.digest!==r.image_digest));return <><p>Pipeline #{r.pipeline_id}</p><code>{r.image_digest}</code>{mismatch&&<p className="warning">Метаданные не совпадают!</p>}<Table heads={['Проверка','Статус']} rows={['image_signature','manifest_signature','artifact_integrity','image_digest','pipeline_id','commit_sha'].map(k=>[k,<Status value={r.checks?.[k]||'NOT_CHECKED'}/>])}/><p>Gate: {r.security_gate} · Predeploy: {r.predeploy_decision}</p><p className="warning">{mismatch?'Развёртывание не подтверждено: несоответствие':r.deploy_allowed===false?'Развёртывание запрещено':'Решение согласно отчёту: '+r.predeploy_decision}</p>{(r.reasons||[]).map((x,i)=><p key={i}>{x}</p>)}</>}
function PassportDownload({id}){
const [message,M]=useState('');
const [busy,B]=useState(false);
async function download(){
B(true);M('');
try{
const response=await fetch(path(id,'release-passport.pdf'));
if(response.status===404)throw Error('PDF-паспорт ещё не опубликован.');
if(!response.ok)throw Error('Не удалось получить паспорт: HTTP '+response.status);
if(!response.headers.get('content-type')?.includes('application/pdf'))throw Error('Получен некорректный формат файла.');
const blob=await response.blob();
const url=URL.createObjectURL(blob);
const a=document.createElement('a');
a.href=url;
a.download=`release-passport-${id}.pdf`;
a.click();
setTimeout(()=>URL.revokeObjectURL(url),1000);
M('PDF-паспорт получен.');
}catch(e){M(e.message)}finally{B(false)}
}
return <div><button disabled={busy} onClick={download}>{busy?'Загрузка…':'Скачать PDF-паспорт'}</button>{message&&<p>{message}</p>}</div>
}
export default function LiveDashboard({page}){const [items,S]=useState([]),[error,E]=useState(''),[busy,B]=useState(false),[selected,P]=useState(''),[other,O]=useState(''),[query,Q]=useState(''),[filter,F]=useState('ALL'),[sort,T]=useState('new'),[demo,D]=useState(null),[updated,U]=useState('');
useEffect(()=>{let alive=true,running=false;async function refresh(){if(running)return;running=true;B(true);try{const list=await get('/api/pipelines'),all=[];for(let i=0;i<list.length;i+=4){if(!alive)return;all.push(...await Promise.all(list.slice(i,i+4).map(async p=>{let detail=p;try{detail=await get(`/api/pipelines/${p.id}`)}catch{}const reports=await Promise.all(names.map(n=>get(path(p.id,n)).catch(e=>({error:e.message}))));return {...detail,reports}})))}if(alive){S(all);E('');U(new Date().toLocaleString())}}catch(e){if(alive)E(e.message)}finally{running=false;if(alive)B(false)}}refresh();const timer=setInterval(refresh,60000);return()=>{alive=false;clearInterval(timer)}},[]);
useEffect(()=>{get(import.meta.env.BASE_URL+'reports/TRUST-DEMO/predeploy-report.json').then(D).catch(()=>{})},[]);
const p=items.find(x=>String(x.id)===selected)||items[0],q=items.find(x=>String(x.id)===other),r=p?.reports||[];const rows=items.filter(x=>[x.id,x.ref,x.sha].join(' ').toLowerCase().includes(query.toLowerCase())&&(filter==='ALL'||decision(x)===filter)).sort((a,b)=>sort==='new'?b.id-a.id:a.id-b.id);
return <div className="live"><p>GitLab API · обновление 60 сек. · {updated||'нет обновлений'} {busy&&' · загрузка…'}</p>{error&&<p className="warning">GitLab недоступен: {error}. {items.length?'Последние полученные данные.':'Нет live-данных.'}</p>}{p&&<label>Релиз <select value={p.id} onChange={e=>P(e.target.value)}>{items.map(x=><option key={x.id} value={x.id}>#{x.id} · {decision(x)}</option>)}</select></label>}
{page==='live'&&<Panel title="Текущий релиз"><p>Gate: {decision(p)} · CI/CD: {p?.status||'—'}</p><div className="metrics">{levels.map(l=><div className="panel metric" key={l}><small>{l}</small><strong>{count(p,l)}</strong></div>)}</div><Table heads={['Артефакт','Доступность']} rows={names.map((n,i)=>[n,r[i]&&!r[i].error?<a href={path(p.id,n)} download>Скачать</a>:r[i]?.error||'Нет данных'])}/><p>SBOM: {r[2]?.components?.length??'—'} · OPA: {r[3]?.violations?.length??'—'}</p>{p&&<PassportDownload key={p.id} id={p.id}/>}</Panel>}
{page==='history'&&<Panel title="История"><div className="filters"><input placeholder="Поиск" value={query} onChange={e=>Q(e.target.value)}/><select value={filter} onChange={e=>F(e.target.value)}>{['ALL','ALLOWED','BLOCKED','UNKNOWN'].map(x=><option key={x}>{x}</option>)}</select><select value={sort} onChange={e=>T(e.target.value)}><option value="new">Сначала новые</option><option value="old">Сначала старые</option></select></div><Table heads={['Pipeline','Дата','Gate','Уязвимости','CI/CD']} rows={rows.map(x=>[<button onClick={()=>P(String(x.id))}>#{x.id}</button>,x.created_at,decision(x),vulns(x)?.length??'—',x.status])}/><label>Сравнить с <select value={other} onChange={e=>O(e.target.value)}><option value="">Выбрать</option>{items.map(x=><option key={x.id} value={x.id}>#{x.id}</option>)}</select></label>{q&&<Table heads={['Уровень',`#${p.id}`,`#${q.id}`]} rows={levels.map(l=>[l,count(p,l),count(q,l)])}/>}</Panel>}
{page==='analytics'&&<><DemoAnalytics/><Panel title="Решения Gate">{!items.length&&<p>Нет данных для статистики.</p>}{items.length>0&&['ALLOWED','BLOCKED','UNKNOWN'].map(d=><p key={d}>{d}: {items.filter(x=>decision(x)===d).length}</p>)}</Panel><Panel title="Динамика"><Table heads={['Pipeline',...levels,'Секунды','OPA']} rows={[...items].reverse().map(x=>[x.id,...levels.map(l=>count(x,l)),x.duration??'—',x.reports[3]?.violations?.length??'—'])}/>{items.map(x=><div className="barrow" key={x.id}><span>#{x.id}</span><div className="track"><div className="bar high" style={{width:100*(vulns(x)?.length||0)/Math.max(1,...items.map(y=>vulns(y)?.length||0))+'%'}}/></div><b>{vulns(x)?.length??'—'}</b></div>)}</Panel><Panel title="Проблемные зависимости"><Table heads={['Пакет','Записей']} rows={Object.entries((vulns(p)||[]).reduce((a,v)=>{const k=v.PkgName||'—';a[k]=(a[k]||0)+1;return a},Object.create(null))).sort((a,b)=>b[1]-a[1]).slice(0,20)}/></Panel></>}
{page==='trust'&&<><Panel title="Trust · live"><Trust r={r[4]} p={p}/></Panel><Demo options={ [['trust-999001.json','Gate BLOCKED · тест'],['trust-999002.json','ALLOWED · тест'],['trust-999003.json','Ошибка подписи · тест']] }>{r=><Trust r={r}/>}</Demo><Panel title="Rollback · live"><Rollback r={r[7]}/></Panel><Demo options={ [['rollback-report.REJECTED.real.json','REJECTED · реальный сохранённый отчёт'],['rollback-report.ROLLED_BACK.mock.json','ROLLED_BACK · тест']] }>{r=><Rollback r={r}/>}</Demo></>}
{page==='guardian'&&<>{p&&<GuardianHistory key={p.id} pipelineId={p.id} revision={updated}/>}<GuardianHistory/><Panel title="Guardian · live"><Guardian r={r[5]}/>{p&&r[8]&&!r[8].error&&<p><a href={path(p.id,'guardian-trivy-report.json')} download>Download Guardian Trivy report</a></p>}</Panel><Demo options={ [['guardian-report.WARNING.json','WARNING · тест'],['guardian-report.OK.json','OK · тест']] }>{r=><Guardian r={r}/>}</Demo></>}
{page==='advisor'&&<><Panel title="Advisor · live"><Advisor r={r[6]}/></Panel><Demo options={ [['advisor-blocked.json','BLOCKED · сохранённый Trivy'],['advisor-allowed.json','ALLOWED · сохранённый Trivy']] }>{r=><Advisor r={r}/>}</Demo></>}</div>}
