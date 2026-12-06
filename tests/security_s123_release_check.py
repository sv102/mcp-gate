import os, sys, hashlib
from pathlib import Path
assert os.geteuid()==10001 and os.getegid()==10001
assert os.environ.get("DATA_DIR")=="/data"
assert not Path("/data/hosts.yaml").exists()
assert not Path("/tmp/gate-stand/app").exists()
manifest={'approval_queue.py': '5cbd533391c36af03a1bdb7515e002c0a586f23809a437727a02188bf952f9cc', 'executor.py': '1931ad12e86939717ae2f5b178a4ad51dd2ff9cbb3457798cc9a414cd750c485', 'main.py': '054bd085c17c14ab219e204d2faba39723376d4331d1e2d50c96ac31eee9bc5e', 'mcp_transport.py': '35bd745dbd20f2416db300200ea7ef07796df16a3c81cf4b5c695728d6f3fcba', 'storage.py': 'e7a1577007f765331633ee095755a9020954937e9c256e34ce73319f74da5398', 'tasks.py': 'a2ed7e8f2319d59fd5032ece849a62a46852194cb78dad6e320298f8c18ca8f6'}
for p,want in manifest.items():
    assert hashlib.sha256((Path("/app")/p).read_bytes()).hexdigest()==want, p
print("IMAGE HASHES 6/6 PASS",flush=True)

"""Integration suite running actual FastAPI/MCP modules; SSH/SFTP mocked."""
import os, sys, time, statistics, threading, copy, json
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

mode=sys.argv[1]
candidate=mode=="candidate"
if candidate:
    sys.path.insert(0,"/app")
else:
    sys.path.insert(0,"/app")
sys.path.append("/app")
os.chdir("/app")
os.environ["DATA_DIR"]="/data/"+mode
Path(os.environ["DATA_DIR"]).mkdir(mode=0o700,exist_ok=False)
import storage, main, auth, executor, ssh_client, notifications, events
from fastapi.testclient import TestClient
storage.ensure_dirs()
events.init()
cfg=storage.load_config()
cfg["instance"]["auth_type"]="basic"
cfg["security"]={"allow_global_key":False}
cfg["events"]={"enabled":False}
storage.save_config(cfg)
calls=[]
lock=threading.Lock()
def ssh(host,cmd):
    with lock:calls.append(("ssh",host["id"],cmd))
    return {"status":"ok","exit_code":0,"output":"synthetic"}
def sftp(host,name,payload,directory):
    with lock:calls.append(("sftp",host["id"],name))
    return {"ok":True,"path":directory+"/"+name,"bytes":len(payload.encode())}
async def no_notify(*args,**kwargs):pass
ssh_client.execute=ssh
ssh_client.write_sandbox_file=sftp
notifications.notify=no_notify
# No real target, no host key or external calls.
read={"cmd":"probe read","category":"read"}
manual={"cmd":"probe manual","category":"write","approval":"strict"}
optimistic={"cmd":"probe timeout","category":"read","approval":"optimistic"}
write={"cmd":"write_sandbox_file","category":"write"}
sets=[{"id":"test","type":"allow","enabled":True,"commands":[read,manual,optimistic,write]}]
def host(name):
    return {"id":name,"name":name,"hostname":"synthetic.invalid","enabled":True,
            "approval_mode":"auto","approval_timeout":1,"rate_limit":0,"command_sets":["test"],"whitelist":[]}
hosts=[host("allowed"),host("other")]
key=storage.new_agent_key()
agent={"id":"test-agent","enabled":True,"allowed_hosts":["allowed"],"command_sets":["test"],"rate_limit":0}
storage.set_agent_key(agent,key)
storage.save_hosts(hosts)
storage.save_command_sets(sets)
storage.save_agents([agent])
def set_agent(**changes):
    a=copy.deepcopy(agent);a.update(changes);storage.save_agents([a])
def client(admin=False):
    c=TestClient(main.app,base_url="https://testserver")
    if admin:
        c.cookies.set(auth.SESSION_COOKIE,auth.new_session(su=time.time()+300))
        c.headers.update({"Origin":"https://testserver"})
    return c
c=client()
adm=client(True)
def http(cmd,host_id="allowed"):
    return c.post("/api/exec",headers={"X-API-Key":key},json={"host_id":host_id,"command":cmd})
def mcp(tool,args):
    r=c.post("/mcp",headers={"Authorization":"Bearer "+key},json={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":tool,"arguments":args}})
    if r.status_code!=200:return "HTTP "+str(r.status_code)
    return r.json()["result"]["content"][0]["text"]
def approve(aid):
    return adm.post("/api/admin/approve/"+aid)
def status(aid):
    return storage.get_queue_item(aid)
results=[]
def check(name,condition):
    results.append(bool(condition));print(mode,name,"PASS" if condition else "FAIL",flush=True)
def stopped(fn):
    before=len(calls);r=fn();return len(calls)==before,r
r=http("probe read");check("HTTP allowed",r.status_code==200 and r.json().get("exit_code")==0)
ok,r=stopped(lambda:http("probe read","other"));check("HTTP foreign host denied",ok and r.status_code==403)
ok,r=stopped(lambda:mcp("exec_command",{"host_id":"other","command":"probe read"}));check("MCP foreign host denied",ok and ("Error" in r or "BLOCKED" in r))
set_agent(allowed_hosts=[])
ok,r=stopped(lambda:http("probe read"));check("empty host list denied",ok and r.status_code==403)
set_agent(command_sets=[])
ok,r=stopped(lambda:http("probe read"));check("empty sets denied",ok and r.status_code==403)
set_agent()
check("MCP AUTO allowed","exit_code=0" in mcp("exec_command",{"host_id":"allowed","command":"probe read"}))
check("MCP SFTP allowed","exit_code=0" in mcp("write_sandbox_file",{"host_id":"allowed","filename":"fixture.txt","content":"synthetic"}))
ok,r=stopped(lambda:mcp("write_sandbox_file",{"host_id":"other","filename":"fixture.txt","content":"synthetic"}));check("MCP SFTP foreign denied",ok and ("Error" in r or "BLOCKED" in r))
r=http("probe manual");aid=r.json()["approval_id"]
before=len(calls)
r=approve(aid);check("manual approval executed once",r.status_code==200 and len(calls)==before+1)
r=approve(aid);check("second approval rejected",r.status_code==404 and len(calls)==before+1)
r=http("probe manual");aid=r.json()["approval_id"]
set_agent(allowed_hosts=["other"])
ok,r=stopped(lambda:approve(aid));check("host revoked after approval",ok)
set_agent()
r=http("probe manual");aid=r.json()["approval_id"]
set_agent(command_sets=[])
ok,r=stopped(lambda:approve(aid));check("allow revoked after approval",ok)
set_agent()
r=http("probe manual");aid=r.json()["approval_id"]
before=len(calls)
r=c.post("/api/admin/approve/"+aid);check("anonymous admin rejected",r.status_code==401 and len(calls)==before)
r=adm.post("/api/admin/reject/"+aid);check("operator reject",r.status_code==200 and len(calls)==before)
# Race two HTTP clients with independent admin sessions.
if candidate:
    r=http("probe manual");aid=r.json()["approval_id"];before=len(calls)
    def contender(_):
        cl=client(True)
        try:return cl.post("/api/admin/approve/"+aid).status_code
        finally:cl.close()
    with ThreadPoolExecutor(max_workers=2) as pool:codes=list(pool.map(contender,range(2)))
    check("concurrent HTTP approvals",sorted(codes)==[200,404] and len(calls)==before+1 and status(aid)["execution_state"]=="success")
    r=http("probe timeout");aid=r.json()["approval_id"]
    time.sleep(1.05)
    entries=storage.cleanup_expired()
    item=next((x for x in entries if x["approval_id"]==aid),None)
    before=len(calls)
    r=executor.run_queued(item,"timeout") if item else {}
    check("optimistic timeout",r.get("status")=="ok" and len(calls)==before+1)
    check("timeout cannot replay",executor.run_queued(item,"timeout")["status"]=="blocked" and len(calls)==before+1)
    # Simulate transport loss, never retry.
    r=http("probe manual");aid=r.json()["approval_id"];before=len(calls)
    def lost(h,cmd):
        with lock:calls.append(("ssh",h["id"],cmd))
        raise RuntimeError("synthetic transport loss")
    ssh_client.execute=lost
    r=approve(aid)
    check("transport unknown",status(aid)["execution_state"]=="unknown" and len(calls)==before+1)
    check("unknown cannot replay",approve(aid).status_code==404 and len(calls)==before+1)
    ssh_client.execute=ssh
# Measure full local HTTP dispatch including audit; no network latency.
times=[]
for _ in range(30):
    start=time.perf_counter();r=http("probe read");times.append((time.perf_counter()-start)*1000)
    if r.status_code!=200 or r.json().get("exit_code")!=0:raise RuntimeError("benchmark command failed")
print(mode,"HTTP latency ms p50/p95:",round(statistics.median(times),2),round(sorted(times)[28],2),flush=True)
print(mode,"TOTAL",sum(results),"/",len(results),flush=True)
if candidate and not all(results):sys.exit(1)

print('IMAGE INTEGRATION PASS',flush=True)
