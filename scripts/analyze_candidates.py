#!/usr/bin/env python3
"""Explainable candidate parameter audit; no network/connectivity claims."""
from __future__ import annotations
import argparse,base64,json,re,hashlib
from collections import Counter
from pathlib import Path
import sys
from urllib.parse import urlsplit,parse_qs,unquote
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.publish import parse_uri
ROOT=Path(__file__).resolve().parents[1]
def inspect(uri):
 item=parse_uri(uri)
 if not item:return {"uri":uri,"protocol":"UNKNOWN","verdict":"MALFORMED","score":0,"connectivity":"NOT_TESTED","checks":[]}
 proto=item["protocol"]; checks=[]; bad=[]; warn=[]
 def ck(k,ok,detail,hard=False):
  checks.append({"code":k,"status":"PASS" if ok else ("FAIL" if hard else "WARN"),"detail":detail})
  if not ok:(bad if hard else warn).append(k)
 data={}; q={}
 try:
  if proto=="VMESS":
   raw=uri.split("://",1)[1].split("#",1)[0].split("?",1)[0]; data=json.loads(base64.b64decode(raw+"="*(-len(raw)%4),altchars=b"-_",validate=True))
   host=str(data.get("add","")); port=int(data.get("port",0)); transport=str(data.get("net","tcp")).lower(); security=str(data.get("tls","")).lower(); sni=str(data.get("sni") or data.get("host") or ""); path=str(data.get("path",""))
   ck("VMESS_JSON",isinstance(data,dict),"VMess JSON decoded",True)
   ck("VMESS_ID",bool(data.get("id")),"UUID present" if data.get("id") else "UUID missing",True)
   ck("VMESS_ALTER_ID",int(data.get("aid",0) or 0)==0,"alterId is modern default" if int(data.get("aid",0) or 0)==0 else "Legacy alterId")
   ck("VMESS_CIPHER",data.get("scy","auto") in {"auto","none","zero","aes-128-gcm","chacha20-poly1305"},"Common cipher" if data.get("scy","auto") in {"auto","none","zero","aes-128-gcm","chacha20-poly1305"} else "Unusual cipher")
  else:
   p=urlsplit(uri); host=p.hostname or item["host"]; port=p.port; q={k:v[-1] for k,v in parse_qs(p.query,keep_blank_values=True).items()}
   transport=(q.get("type") or q.get("net") or ("tcp" if proto in {"TROJAN","SS","SSR","TUIC"} else "unspecified")).lower()
   security=(q.get("security") or ("tls" if proto=="TROJAN" else "unspecified")).lower(); sni=q.get("sni") or q.get("host",""); path=unquote(q.get("path",""))
  ck("HOST",bool(host),"Host parsed" if host else "Host missing",True)
  ck("PORT",bool(port and 1<=int(port)<=65535),"Port valid" if port and 1<=int(port)<=65535 else "Port missing/out of range",True)
  ck("HOST_CHARS",bool(re.fullmatch(r"[A-Za-z0-9._:-]+",host or "")),"Host syntax plausible" if re.fullmatch(r"[A-Za-z0-9._:-]+",host or "") else "Unusual host characters")
  ck("LOCAL_HOST",not(host in {"localhost","0.0.0.0"} or host.endswith(".local")),"Not obvious local-only host" if not(host in {"localhost","0.0.0.0"} or host.endswith(".local")) else "Local-only host")
  ck("TRANSPORT",transport in {"tcp","raw","ws","grpc","httpupgrade","xhttp","kcp","quic","h2","http"},"Recognized transport" if transport in {"tcp","raw","ws","grpc","httpupgrade","xhttp","kcp","quic","h2","http"} else "Unknown transport")
  ck("SECURITY",security in {"tls","reality","none",""},"Recognized security mode" if security in {"tls","reality","none",""} else "Unknown security mode")
  ck("SNI",not sni or bool(re.fullmatch(r"[A-Za-z0-9.-]{1,253}",sni)),"SNI syntax plausible" if not sni or re.fullmatch(r"[A-Za-z0-9.-]{1,253}",sni) else "Invalid SNI syntax")
  ck("TLS_SNI",security!="tls" or bool(sni),"TLS SNI supplied" if security!="tls" or sni else "TLS has no SNI/host")
  ck("REALITY",security!="reality" or all(q.get(k) for k in ("pbk","fp","sni")),"REALITY fields present" if security!="reality" or all(q.get(k) for k in ("pbk","fp","sni")) else "Missing REALITY pbk/fp/SNI")
  ck("REALITY_SID",security!="reality" or len(q.get("sid","")) in {0,2,4,6,8,10,12,14,16},"REALITY short ID plausible" if security!="reality" or len(q.get("sid","")) in {0,2,4,6,8,10,12,14,16} else "Invalid short ID length")
  ck("TLS_FP",not q.get("fp") or q["fp"] in {"chrome","firefox","safari","ios","edge","random","randomized"},"TLS fingerprint common/absent" if not q.get("fp") or q["fp"] in {"chrome","firefox","safari","ios","edge","random","randomized"} else "Unusual TLS fingerprint")
  ck("WS_PATH",transport!="ws" or bool(path),"WS path supplied" if transport!="ws" or path else "WS path absent")
  ck("GRPC_SERVICE",transport!="grpc" or bool(q.get("serviceName") or data.get("path")),"gRPC service supplied" if transport!="grpc" or q.get("serviceName") or data.get("path") else "gRPC serviceName absent")
  ck("HTTPUPGRADE_PATH",transport!="httpupgrade" or bool(path),"HTTPUpgrade path supplied" if transport!="httpupgrade" or path else "HTTPUpgrade path absent")
  ck("XHTTP_PATH",transport!="xhttp" or bool(path),"XHTTP path supplied" if transport!="xhttp" or path else "XHTTP path absent")
  ck("URI_LENGTH",len(uri)<=4096,"URI length acceptable" if len(uri)<=4096 else "Long import URI")
  ck("COMMON_PORT",port in {80,443,8443,2053,2083,2087,2096,9443},"Common port" if port in {80,443,8443,2053,2083,2087,2096,9443} else "Uncommon port (not defect)")
  ck("PROTOCOL",proto in {"VLESS","VMESS","TROJAN","HYSTERIA2","HY2","SS","SSR","TUIC"},"Protocol recognized" if proto in {"VLESS","VMESS","TROJAN","HYSTERIA2","HY2","SS","SSR","TUIC"} else "Unsupported protocol")
  ck("LABEL",bool(urlsplit(uri).fragment),"Label supplied" if urlsplit(uri).fragment else "No label; cosmetic only")
 except Exception as e:ck("DEEP_PARSE",False,"Decode error: "+type(e).__name__,True)
 score=max(0,100-18*len(bad)-5*len(warn)); verdict="TECHNICALLY_INCOMPLETE" if bad else ("SUITABLE_WITH_WARNINGS" if warn else "STRUCTURALLY_SUITABLE")
 return {"fingerprint":item["fingerprint"],"uri":uri,"protocol":proto,"host":item["host"],"port":locals().get("port"),"transport":locals().get("transport","unknown"),"security":locals().get("security","unknown"),"sni":locals().get("sni",""),"verdict":verdict,"score":score,"blockers":bad,"warnings":warn,"checks":checks,"connectivity":"NOT_TESTED","client_compatibility":"NOT_TESTED","service_access":"NOT_TESTED"}
def run(src,dst,md):
 rows=[]
 for line in src.read_text(encoding="utf-8").splitlines():
  if line.strip() and not line.lstrip().startswith("#"):
   x=inspect(line.strip())
   if x["protocol"]!="UNKNOWN":rows.append(x)
 rows.sort(key=lambda x:(-x["score"],x["protocol"],x["host"],x["fingerprint"]))
 counts=Counter(x["verdict"] for x in rows); protos=Counter(x["protocol"] for x in rows)
 result={"schema_version":1,"candidate_count":len(rows),"unique_fingerprints":len({x["fingerprint"] for x in rows}),"connectivity_tested":0,"verdict_counts":dict(sorted(counts.items())),"protocol_counts":dict(sorted(protos.items())),"rows":rows}
 dst.parent.mkdir(parents=True,exist_ok=True); dst.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
 lines=["# SAMSON — технический аудит кандидатов","","Оцениваются URI и параметры. Доступность, скорость, страна, безопасность узла и доступ к сервисам НЕ проверялись.","",f"- Кандидатов: **{len(rows)}**",f"- Уникальных fingerprint: **{result['unique_fingerprints']}**","- Проверок подключения: **0**","","## Итог"]
 lines += [f"- {k}: **{v}**" for k,v in sorted(counts.items())]
 lines += ["","## Протоколы"]+[f"- {k}: **{v}**" for k,v in sorted(protos.items())]
 lines += ["","## Кандидаты","","| № | Протокол | Узел | Порт | Балл | Заключение | Проблемы |","|---:|---|---|---:|---:|---|---|"]
 for i,x in enumerate(rows,1):lines.append(f"| {i} | {x['protocol']} | {x['host']} | {x.get('port') or '—'} | {x['score']} | {x['verdict']} | {', '.join(x['blockers']+x['warnings']) or '—'} |")
 md.parent.mkdir(parents=True,exist_ok=True); md.write_text("\n".join(lines)+"\n",encoding="utf-8")
 print(json.dumps({k:v for k,v in result.items() if k!="rows"},ensure_ascii=False,indent=2)); return result
if __name__=="__main__":
 ap=argparse.ArgumentParser(); ap.add_argument("--input",type=Path,default=ROOT/"data/published/PENDING.txt"); ap.add_argument("--json",type=Path,default=ROOT/"data/published/candidate_analysis.json"); ap.add_argument("--markdown",type=Path,default=ROOT/"docs/CANDIDATE_AUDIT.md"); a=ap.parse_args(); run(a.input,a.json,a.markdown)
