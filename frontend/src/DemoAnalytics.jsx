import React,{useEffect,useState} from 'react';

export default function DemoAnalytics(){
  const [rows,R]=useState([]);
  const [error,E]=useState('');

  useEffect(()=>{
    const base=import.meta.env.BASE_URL+'reports/';
    Promise.all(['BLOCKED','ALLOWED'].map(async name=>{
      const response=await fetch(base+name+'/trivy-report.json');
      if(!response.ok)throw Error('HTTP '+response.status);
      const report=await response.json();
      if(!Array.isArray(report.Results))throw Error('Invalid Trivy report');
      const vulnerabilities=report.Results.flatMap(r=>r.Vulnerabilities||[]);
      return {name,id:name==='BLOCKED'?3:6,vulnerabilities};
    })).then(R).catch(e=>E(e.message));
  },[]);

  const levels=['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'];
  const max=Math.max(1,...rows.map(r=>r.vulnerabilities.length));

  return <section className="panel">
    <h2>Release Analytics</h2>
    <p>Demo mode - archived CI/CD reports</p>
    {error&&<p className="warning">{error}</p>}
    {!error&&!rows.length&&<p>Loading...</p>}
    <div className="metrics">
      {rows.map(r=><div className="panel metric" key={r.id}>
        <small>{r.name} - Pipeline #{r.id}</small>
        <strong>{r.vulnerabilities.length}</strong>
        <small>Vulnerabilities</small>
      </div>)}
    </div>
    <h3>Vulnerability comparison</h3>
    {rows.map(r=><div className="barrow" key={r.id}>
      <span>#{r.id}</span>
      <div className="track">
        <div className="bar high" style={{width:100*r.vulnerabilities.length/max+'%'}}/>
      </div>
      <b>{r.vulnerabilities.length}</b>
    </div>)}
    <div className="tablewrap">
      <table>
        <thead><tr><th>Pipeline</th><th>Gate</th>{levels.map(l=><th key={l}>{l}</th>)}</tr></thead>
        <tbody>{rows.map(r=><tr key={r.id}>
          <td>#{r.id}</td>
          <td className={r.name==='ALLOWED'?'ok':'fail'}>{r.name}</td>
          {levels.map(l=><td key={l}>{r.vulnerabilities.filter(v=>(levels.includes(v.Severity)?v.Severity:'UNKNOWN')===l).length}</td>)}
        </tr>)}</tbody>
      </table>
    </div>
    <h3>Gate decisions</h3>
    <p>ALLOWED: {rows.filter(r=>r.name==='ALLOWED').length}</p>
    <p>BLOCKED: {rows.filter(r=>r.name==='BLOCKED').length}</p>
  </section>;
}
