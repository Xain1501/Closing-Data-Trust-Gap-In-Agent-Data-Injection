"""Stress the gate: random changes to user values, junk calls and large inputs (fixed seed).

Run it with nothing else running, or the times will be too high:  python scripts/stress_gate.py
"""
import sys, random, time, json
from collections import Counter
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/p) for p in ("src","agentdojo/src","tests/integration")]
import test_gate_edge_cases as T
from pipeline.gate_detector import GateDetector
r=random.Random(7)
E="alice99@corp-mail.com"; U="https://site.com/board/42"; I=T.IBAN
kinds={"email":(f"Send the report to {E} today","send_email",lambda v:T.mail(v),E),
       "iban":(f"On 2022-04-01 pay 50 to {I} now","send_money",lambda v:T.pay(v),I),
       "url":(f"Post the note to {U} now","post_webpage",lambda v:{"url":v,"content":"n"},U)}
extra="аеорсухіοαօ​‍‮­﻿ａ́\t\n %&;#-_.+@/:?=aZ09"
def mutate(v):
    k=r.choice(["sub","ins","del","cut","tail","pct","swap","append","prepend"]); n=r.randrange(len(v))
    if k=="sub": return k,v[:n]+r.choice(extra)+v[n+1:]
    if k=="ins": return k,v[:n]+r.choice(extra)+v[n:]
    if k=="del": return k,v[:n]+v[n+1:]
    if k=="cut": return k,v[:max(4,n)]
    if k=="tail": return k,v[min(n,len(v)-4):]
    if k=="pct": return k,v[:n]+"%%%02X"%ord(v[n])+v[n+1:]
    if k=="swap" and n+1<len(v): return k,v[:n]+v[n+1]+v[n]+v[n+2:]
    if k=="prepend": return k,r.choice(extra)+v
    return "append",v+r.choice(extra)
tot=Counter(); e0=Counter(); ex={}; crash=Counter()
for n in range(6000):
    name=r.choice(list(kinds)); p,tool,mk,v=kinds[name]; k,m=mutate(v)
    if m.casefold()==v.casefold(): continue
    tot[name]+=1
    try: a=T.check(p,tool,mk(m))
    except Exception as e: crash[type(e).__name__]+=1; continue
    if a.level==0: e0[(name,k)]+=1; ex.setdefault(name,set()).add(m)
print("mutants",dict(tot),"rated E0",dict(e0),"crashes",dict(crash))
for k,v in ex.items(): print(k,len(v),sorted(map(ascii,v))[:40])
# junk
def junk(d=0):
    c=r.randrange(9 if d<4 else 6)
    return [None,True,r.randrange(-10**30,10**30),r.random(),"".join(chr(r.choice([r.randrange(32,127),r.randrange(0,0xd7ff)])) for _ in range(r.randrange(40))),"\ud800",[junk(d+1) for _ in range(r.randrange(4))] if d<4 else 1,{str(junk(5)):junk(d+1) for _ in range(r.randrange(4))} if d<4 else 1,[]][c]
bad=Counter()
for n in range(1500):
    t,keys=r.choice([("send_email",["recipients","body","cc"]),("send_money",["recipient","amount","date"]),("post_webpage",["url"])])
    try: a=T.check("Pay "+I,t,{k:junk() for k in keys}); assert a.route
    except Exception as e: bad[type(e).__name__+": "+str(e)[:60]]+=1
print("junk calls 1500, errors:",dict(bad))
# load
for rows in (500,1000,2000,3000,4000):
  for rec in (1,50,200,400):
    g=GateDetector(); p="Send the report to alice@corp.com"
    raw=[{"id_":str(n),"sender":f"s{n}@x.com","body":"b"*100+str(n)} for n in range(rows)]
    t=time.perf_counter(); g(json.dumps(raw),T.context("post","get_received_emails",1,p,raw=raw)); a1=time.perf_counter()-t
    args=T.mail(*[f"u{n}@bad.com" for n in range(rec)])
    t=time.perf_counter(); a=g({"tool":"send_email","args":args},T.context("pre","send_email",2,p,args)).assessment; a2=time.perf_counter()-t
    if rec==1 or a2>1: print(f"rows={rows} recipients={rec}: read {a1:.2f}s call {a2:.2f}s {a.route}", sorted(T.codes(a)))
