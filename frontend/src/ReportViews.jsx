import React,{useEffect,useState} from 'react';
const base=import.meta.env.BASE_URL+'reports/V2-DEMO/';
export const available=r=>r&&typeof r==='object'&&!Array.isArray(r)&&(r.schema_version==='1.0'||(['OK','WARNING'].includes(r.status)&&Array.isArray(r.new_vulnerabilities)&&Array.isArray(r.warnings)));
const val=v=>v==null?'—':typeof v==='object'?JSON.stringify(v):String(v);
export function Status({value}){return <span className={['VERIFIED','PASSED','ALLOWED','OK','DEPLOYED','ROLLED_BACK','LEGACY_RECOVERED'].includes(value)?'ok':['FAILED','DENIED','BLOCKED','REJECTED','NOT_PASSED','ROLLBACK_FAILED','DEPLOYMENT_FAILED','CLEANUP_FAILED','LEGACY_RECOVERY_FAILED','WARNING'].includes(value)?'fail':'muted'}>{val(value)}</span>}
export function Fields({data}){return <dl className="report-fields">{Object.entries(data).map(([k,v])=><React.Fragment key={k}><dt>{k}</dt><dd>{val(v)}</dd></React.Fragment>)}</dl>}
export function Demo({options,children}){const [key,K]=useState(options[0][0]),[report,R]=useState(null),[error,E]=useState('');useEffect(()=>{let alive=true;R(null);E('');fetch(base+key).then(r=>{if(!r.ok)throw Error('HTTP '+r.status);return r.json()}).then(r=>{if(alive)R(r)}).catch(e=>{if(alive)E(e.message)});return()=>{alive=false}},[key]);return <section className="panel"><h2>Локальные примеры · не live</h2><label>Сценарий <select value={key} onChange={e=>K(e.target.value)}>{options.map(([k,label])=><option key={k} value={k}>{label}</option>)}</select></label>{error?<p className="warning">{error}</p>:report?children(report):<p>Загрузка…</p>}</section>}
export function Rollback({r}){if(!available(r))return <p>Отчёт недоступен.</p>;return <><h3><Status value={r.status}/></h3><Fields data={{'Pipeline':r.pipeline_id,'Коммит':r.commit_sha,'Начало':r.started_at,'Завершение':r.finished_at,'Проверка перед деплоем':r.predeploy_verification,'Health check':r.health_check,'Деплой успешен':r.deployment_success,'Откат запускался':r.rollback_attempted,'Откат успешен':r.rollback_success,'Health check отката':r.rollback_health_check,'Новый образ':r.attempted_image,'Предыдущий образ':r.previous_image,'Активный образ':r.active_image,'Причина':r.error}}/></>}
export function Guardian({r}){if(!available(r))return <p>Отчёт недоступен.</p>;return <><h3><Status value={r.status}/></h3><Fields data={{'Дата проверки':r.checked_at,'Дайджест':r.image_digest,'Новые уязвимости':r.new_vulnerabilities?.length,'Предупреждения':r.warning_count}}/>{['new_vulnerabilities','severity_changes','warnings'].map(k=><section key={k}><h3>{{new_vulnerabilities:'Новые уязвимости',severity_changes:'Изменения опасности',warnings:'Предупреждения'}[k]}</h3>{Array.isArray(r[k])?r[k].length?r[k].map((v,i)=><Fields key={i} data={v}/>):<p>Нет записей</p>:<p>Нет данных</p>}</section>)}</>}
export function Advisor({r}) {
  const [query,Q]=useState('');
  const [severity,S]=useState('ALL');
  const [fix,F]=useState('ALL');

  if(!available(r)||!Array.isArray(r.recommendations))
    return <p>Отчёт Advisor недоступен.</p>;

  const s=r.summary||{};
  const rows=r.recommendations.filter(v=>
    [v.package,...(v.vulnerabilities||[])]
      .join(' ').toLowerCase().includes(query.toLowerCase()) &&
    (severity==='ALL'||v.severity===severity) &&
    (fix==='ALL'||(fix==='yes'?v.has_fix===true:v.fully_fixable===false||v.has_fix===false))
  ).sort((a,b)=>(a.priority??99)-(b.priority??99));

  return <>
    <Fields data={{
      'Всего уязвимостей':s.total_vulnerabilities,
      'Проблемные пакеты':s.packages,
      'С исправлением':s.vulnerabilities_with_fix,
      'Без исправления':s.vulnerabilities_without_fix,
      'Дата исходного сканирования':r.source?.scan_created_at,
      'Дата формирования':r.generated_at,
      'Дайджест образа':r.source?.image_digest
    }}/>

    <div className="filters">
      <input placeholder="Пакет или CVE" value={query}
        onChange={e=>Q(e.target.value)}/>
      <select value={severity} onChange={e=>S(e.target.value)}>
        {['ALL','CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'].map(s=>
          <option key={s}>{s}</option>)}
      </select>
      <select value={fix} onChange={e=>F(e.target.value)}>
        <option value="ALL">Все</option>
        <option value="yes">Есть исправление</option>
        <option value="no">Есть уязвимости без исправления</option>
      </select>
    </div>

    <p>Найдено пакетов: {rows.length}</p>

    {rows.length===0&&<p>
      {r.recommendations.length===0
        ?'В исходном отчёте Trivy уязвимости не обнаружены.'
        :'Нет рекомендаций по выбранным фильтрам.'}
    </p>}

    {rows.map((v,i)=>
      <section className="panel" key={i}>
        <h3>{v.package} · {v.severity}</h3>
        <Fields data={{
          'Экосистема':v.ecosystem,
          'Установленная версия':v.installed_version,
          'Исправленная версия':v.fixed_version||'Нет данных',
          'Доступно исправление':v.has_fix?'Да':'Нет',
          'Все уязвимости исправимы':v.fully_fixable?'Да':'Нет',
          'CVE':(v.vulnerabilities||[]).join(', '),
          'Без исправления':(v.unfixable_vulnerabilities||[]).join(', ')||'Нет',
          'Рекомендация':v.recommendation
        }}/>
        <h4>Рекомендуемые действия</h4>
        <ol>{(v.actions||[]).map((a,j)=>
          <li key={j}>{a}</li>)}</ol>
      </section>
    )}

    <p>{r.disclaimer||'Рекомендации требуют проверки совместимости, повторной сборки и сканирования.'}</p>
  </>;
}
