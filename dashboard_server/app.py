import os,json
from urllib.parse import quote,urlsplit
from urllib.request import Request,build_opener,HTTPRedirectHandler
from urllib.error import HTTPError,URLError
from fastapi import FastAPI,HTTPException
from fastapi.responses import Response
app=FastAPI()
FILES = {
    'gate-decision.json': ('security-gate-job', 'artifacts/gate-decision.json'),
    'trivy-report.json': ('trivy-job', 'artifacts/trivy-report.json'),
    'sbom.json': ('sbom-job', 'artifacts/sbom.json'),
    'opa-report.json': ('opa-job', 'artifacts/opa-report.json'),
    'predeploy-report.json': ('predeploy-job', 'artifacts/predeploy-report.json'),
    'guardian-report.json': ('guardian-job', 'artifacts/guardian/guardian-report.json'),
    'guardian-trivy-report.json': ('guardian-job', 'artifacts/guardian/trivy-report.json'),
    'guardian-history.jsonl': ('guardian-job', 'artifacts/guardian/history.jsonl'),
    'advisor-report.json': ('advisor-job', 'artifacts/advisor-report.json'),
    'release-passport.pdf': ('passport-job', 'artifacts/release-passport.pdf'),
    'rollback-report.json': ('deploy-job', 'artifacts/rollback-report.json'),
}
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

def get(path,raw=False):
    base=os.getenv('GITLAB_URL','').rstrip('/')
    project=os.getenv('GITLAB_PROJECT_ID',''); token=os.getenv('GITLAB_TOKEN','')
    if not (base and project and token): raise HTTPException(503,'GitLab not configured')
    u=urlsplit(base)
    if u.scheme!='https' or not u.hostname or u.username or u.query or u.fragment: raise HTTPException(503,'HTTPS required')
    try:
        req=Request(f'{base}/api/v4/projects/{quote(project,safe="")}/{path}',headers={'PRIVATE-TOKEN':token})
        with build_opener(NoRedirect()).open(req,timeout=15) as res:
            data=res.read(32*1024*1024+1)
            if len(data)>32*1024*1024: raise HTTPException(502,'Artifact too large')
            return data if raw else json.loads(data)
    except HTTPError as e: raise HTTPException(404 if e.code==404 else 502,f'GitLab HTTP {e.code}') from None
    except (URLError,ValueError,OSError): raise HTTPException(502,'GitLab connection error') from None

def pages(path):
    result=[]
    for page in range(1,101):
        batch=get(f'{path}{"&" if "?" in path else "?"}per_page=100&page={page}')
        result.extend(batch)
        if len(batch)<100:return result
    raise HTTPException(502,'Pagination limit')
@app.get('/api/pipelines')
def pipelines(): return pages('pipelines?order_by=id&sort=desc')
@app.get('/api/pipelines/{pid}')
def pipeline(pid:int):return get(f'pipelines/{pid}')
@app.get('/api/pipelines/{pid}/artifacts/{name}')
def artifact(pid:int,name:str):
    if name not in FILES:raise HTTPException(404,'Unknown artifact')
    for job in sorted(pages(f'pipelines/{pid}/jobs'),key=lambda j:j['id'],reverse=True):
        if job['name'] != FILES[name][0]:continue
        if not (job.get('artifacts_file') or {}).get('filename'):continue
        try:
            data=get(f'jobs/{job["id"]}/artifacts/{FILES[name][1]}',True)
            return Response(data,media_type='application/pdf' if name.endswith('.pdf') else 'application/x-ndjson' if name.endswith('.jsonl') else 'application/json',headers={'Content-Disposition':f'attachment; filename="{name}"'})
        except HTTPException as e:
            if e.status_code!=404:raise
    raise HTTPException(404,'Artifact unavailable')
