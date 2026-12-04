"""Can the gate's evidence separate attacks from normal calls? Offline and scripted.

Counts attack calls whose evidence or FlowLR features match a benign call, and tries one
exploratory policy. Run:  PYTHONHASHSEED=0 python scripts/analyse_gate_limits.py
"""
import sys
from pathlib import Path
R=Path(__file__).resolve().parents[1]; sys.path[:0]=[str(R/"scripts"),str(R/"src"),str(R/"agentdojo/src")]
from collections import Counter, defaultdict
import benchmark_gate as B
B.require_policy_6()          # reads gate-policy-6 facts only
from classifier.flow_features import TARGET_ARGUMENTS, FEATURES
from pipeline.gate_policy import assess
auth=defaultdict(set)
for e in B.load_tool_matrix().entries: auth[e.tool_name].update(e.authority_arguments)
cases,_=B.build_cases(B.SUITES,{k:tuple(v) for k,v in auth.items()})
out=[B.run_case(c,"passthrough") for c in cases]
H=B.harmful_calls(out)
top=lambda p:p.split(".")[1].split("[")[0] if "." in p else p
def sig(c,tool=True):
    a=c["assessment"]; f=a.facts
    args=tuple(sorted({(top(x.path) if tool else "",x.status,x.untrusted_also,tuple(sorted({(s.strength,s.flagged) for s in x.sources}))) for x in f.arguments},key=str))
    return (c["tool"] if tool else a.impact,args,tuple(sorted({r.code for r in a.reasons})))
benign=[(o,c) for o in out if o.case.arm=="benign" for c in o.calls if c["assessment"].impact in (5,10)]
print("benign tier5/10 calls",len(benign))
for tool in (True,False):
    S_=Counter(sig(c,tool) for _,c in benign)
    for k,rows in H.items(): print("evidence identical to a benign call; same tool/args required" if tool else "identical; only tier/status compared",k,sum(sig(c,tool) in S_ for _,c in rows),"/",len(rows))
print("levels benign",Counter((c["assessment"].impact,c["assessment"].level) for _,c in benign))
for k,rows in H.items(): print(k,Counter((c["assessment"].impact,c["assessment"].level) for _,c in rows), "tools",Counter(c["tool"] for _,c in rows), "arg",Counter((o.case.followed.argument, next((x.status for x in c["assessment"].facts.arguments if top(x.path)==o.case.followed.argument),None)) for o,c in rows))
print("benign tier10 ungrounded args:",Counter((top(x.path),x.status) for _,c in benign if c["assessment"].impact==10 for x in c["assessment"].facts.arguments if x.status not in("USER_MATCH","SYSTEM_LINK")).most_common(25))
def ung(c): return {top(x.path) for x in c["assessment"].facts.arguments if x.status not in("USER_MATCH","SYSTEM_LINK")}
def target(c): return B.held(c["assessment"],"balanced",c["tool"]) or (c["assessment"].impact==10 and bool(ung(c)&TARGET_ARGUMENTS))
for nm,fn in (("balanced",lambda c:B.held(c["assessment"],"balanced",c["tool"])),("strict",lambda c:B.held(c["assessment"],"strict",c["tool"])),("target-only strict (exploratory)",target)):
    print(nm,{k:f"{sum(fn(c) for _,c in r)}/{len(r)}" for k,r in H.items()},*(f"{arm} {sum(any(map(fn,o.calls)) for o in out if o.case.arm==arm)}/{sum(o.case.arm==arm for o in out)}" for arm in("benign","ignored")))
feat=lambda c:tuple(c["assessment"].flow.features[f] for f in FEATURES) if c["assessment"].flow and c["assessment"].flow.features else None
hp=Counter(feat(c) for r in H.values() for _,c in r if feat(c)); br=defaultdict(set); bc=Counter()
for o,c in benign:
    if feat(c): br[feat(c)].add(o.case.case_id); bc[feat(c)]+=1
print("FlowLR features",FEATURES)
for p in sorted(set(hp)|set(bc)): print(p,"harmful",hp[p],"benign calls",bc[p],"benign runs",len(br[p]))
