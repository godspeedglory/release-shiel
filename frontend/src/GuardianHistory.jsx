import React,{useEffect,useState} from 'react';

export default function GuardianHistory(){
  const [rows,R]=useState([]);
  const [error,E]=useState('');
  const [filter,F]=useState('');

  useEffect(()=>{
    fetch(import.meta.env.BASE_URL+'reports/V2-DEMO/guardian-history.jsonl')
      .then(r=>{
        if(!r.ok)throw Error('HTTP '+r.status);
        return r.text();
      })
      .then(t=>R(t.split(/\r?\n/).filter(s=>s.trim()).map(s=>JSON.parse(s)).sort((a,b)=>Date.parse(b.checked_at)-Date.parse(a.checked_at))))
      .catch(e=>E(e.message));
  },[]);

  const risk=r=>{
    const values=[...(r.new_vulnerabilities||[]),...(r.warnings||[])].map(v=>v.severity);
    return ['CRITICAL','HIGH','MEDIUM','LOW'].find(s=>values.includes(s))||'NONE';
  };

  return <section className="panel">
    <h2>Guardian History</h2>
    <p>Demo history - local test reports</p>
    <input placeholder="Filter by image digest" value={filter} onChange={e=>F(e.target.value)}/>
    {error&&<p className="warning">{error}</p>}
    <div className="tablewrap">
      <table>
        <thead><tr>
          <th>Scan date (UTC)</th>
          <th>Status</th>
          <th>New CVE</th>
          <th>Risk</th>
          <th>Warnings</th>
        </tr></thead>
        <tbody>
          {rows.filter(r=>(r.image_digest||'').includes(filter)).map((r,i)=><tr key={i}>
            <td>{r.checked_at}</td>
            <td className={r.status==='OK'?'ok':'fail'}>{r.status}</td>
            <td>{r.new_vulnerabilities?.length??0}</td>
            <td className={risk(r)==='CRITICAL'?'fail':'muted'}>{risk(r)}</td>
            <td>{r.warning_count??0}</td>
          </tr>)}
        </tbody>
      </table>
    </div>
    <p>Risk reflects new findings, not overall image security.</p>
  </section>;
}
