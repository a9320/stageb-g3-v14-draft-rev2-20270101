#!/bin/bash
# G3 S06 v1.4: BUILD retry with LEGACY builder (DOCKER_BUILDKIT=0 docker build --network=host) + precheck + fixed long timeout
# (GPT建议137; small revision per GPT建议138: P0-1 delta-only proxy evidence / P0-2 fail-closed snapshot capture /
#  P1-1 cache_hits_recorded in gate / P1-2 RUN execution evidence in gate / P1-3 build-context in precheck + structured
#  BLOCKED_ENV on every pre-build branch; run g3-r3-20270101).
#  (A) builder = classic/legacy builder: `timeout ... env DOCKER_BUILDKIT=0 docker build --network=host ...` (no buildx, no
#      `--allow network.host`, no `--load`, no entitlement classification); precheck first inside this script;
#  (B) no `docker buildx version` / `docker buildx inspect` calls in S06 (not BuildKit);
#  (C) legacy output parsing (Step N/M / Running in / Removed|Removing intermediate container / Using cache / Successfully built /
#      Successfully tagged) -> build-output-summary.json + cache-notes.txt; RUN step execution evidence (run_steps_*);
#  (D) cache semantics: legacy layer cache hits (`Using cache` lines) are recorded; a cache hit is NOT a from-scratch
#      verification (BuildKit "Build cache" in `docker system df` is a different cache store and is NOT the legacy cache);
#  (E) failure semantics: rc=124/137 timeout, other rc failure, partial image tag present/absent, residual intermediate
#      containers recorded (never removed/pruned); image identity cross-check (inspect Id vs `Successfully built` prefix);
#  (F) `--network=host` scope: legacy builder applies it to RUN instructions (`--network string  Set the networking mode
#      for the RUN instructions during build`); evidence = proxy.log DELTA of THIS build (before/after line offset) +
#      `Running in` lines; history (e.g. P2 probe) can never satisfy the gate;
#  (G) snapshots (ss / containers / images / df) save rc + format validation -> snapshot-status.json; capture failure or
#      format anomaly -> residual status UNKNOWN (never 0) -> BUILD_EVIDENCE_GATE_FAILED.
set -u
EV="/mnt/d/desk-top/NVIDIA DGX Spark黑客松/ic27-tmp/g3-r3-20270101"
OUT="$EV/03-image/build-v14"; IO="$EV/03-image/image-inspect"; mkdir -p "$OUT" "$IO"
PROXYLOG="$EV/01-network/allowlist-build/proxy.log"

block(){   # GPT138 P1-3: every pre-build blocking branch writes a structured BLOCKED_ENV record
  local why="${1:-BLOCKED_ENV}"
  echo "STOP: $why" | tee -a "$OUT/build.log"
  {
    echo "build_rc=BLOCKED_ENV"
    echo "build_result=BLOCKED_ENV"
    echo "reason=$why"
    echo "BUILD_RESULT=BLOCKED_ENV"
  } > "$OUT/build-result.txt"
  echo "build_rc=BLOCKED_ENV" > "$OUT/build_rc.txt"
  post_reconcile "BLOCKED_ENV: $why"
  exit 1
}
fail(){
  echo "STOP: $1" | tee -a "$OUT/build.log"
  {
    echo "build_rc=FAIL"
    echo "build_result=FAIL:$1"
    echo "BUILD_RESULT=BUILD_FAILED"
  } > "$OUT/build-result.txt"
  post_reconcile "FAIL:$1"
  exit 1
}

snap(){   # snap <name> <cmd...> : read-only snapshot with rc + stderr captured separately (GPT138 P0-2)
  local name="$1"; shift
  timeout 15s "$@" > "$OUT/$name.txt" 2> "$OUT/$name.err"
  echo $? > "$OUT/$name.rc"
}

proxy_before(){   # GPT138 P0-1: record proxy.log identity/offset BEFORE the build
  if [ -f "$PROXYLOG" ]; then
    local L=$(wc -l < "$PROXYLOG" 2>/dev/null || echo -1)
    local B=$(stat -c %s "$PROXYLOG" 2>/dev/null || echo -1)
    local S=$(sha256sum "$PROXYLOG" 2>/dev/null | awk '{print $1}')
    local LAST=$(tail -n 1 "$PROXYLOG" 2>/dev/null | head -c 400)
    echo "$L" > "$OUT/proxy-before.lines"
    { echo "proxy_log=$PROXYLOG"; echo "exists=true"; echo "lines=$L"; echo "bytes=$B"; echo "sha256=$S"; echo "last_line=$LAST"; } > "$OUT/proxy-before.txt"
  else
    echo "-1" > "$OUT/proxy-before.lines"
    { echo "proxy_log=$PROXYLOG"; echo "exists=false"; echo "lines=-1"; echo "bytes=-1"; echo "sha256="; echo "last_line="; } > "$OUT/proxy-before.txt"
  fi
}

proxy_delta_summary(){   # GPT138 P0-1: judge ONLY the records appended during this build
  local BEFORE=-1
  [ -f "$OUT/proxy-before.lines" ] && BEFORE=$(tr -d '[:space:]' < "$OUT/proxy-before.lines" 2>/dev/null || echo -1)
  local AFTER=-1 DELTA_SHA=""
  if [ -f "$PROXYLOG" ]; then AFTER=$(wc -l < "$PROXYLOG" 2>/dev/null || echo -1); fi
  if [ -f "$PROXYLOG" ] && [ "$BEFORE" -ge 0 ] 2>/dev/null; then
    tail -n +$((BEFORE + 1)) "$PROXYLOG" > "$OUT/proxy-delta.jsonl" 2>/dev/null || true
    DELTA_SHA=$(sha256sum "$OUT/proxy-delta.jsonl" 2>/dev/null | awk '{print $1}')
  else
    : > "$OUT/proxy-delta.jsonl"
  fi
  python3 - "$OUT/proxy-delta.jsonl" "$OUT/proxy-summary.json" "$BEFORE" "$AFTER" "$DELTA_SHA" "$PROXYLOG" <<'PY'
import sys, json, os
delta_path, outp, before, after, delta_sha, logp = sys.argv[1:7]
ALLOW = {"httpbin.org","download.docker.com","archive.ubuntu.com","security.ubuntu.com",
         "dl-cdn.alpinelinux.org","cdn.alpinelinux.org","pypi.org","files.pythonhosted.org"}
try: before = int(before)
except Exception: before = -1
try: after = int(after)
except Exception: after = -1
conn_end, deny, allowed, deny_by_decision = {}, {}, {}, {}
connect_allowed_200 = 0
connect_allowed_targets = {}
parse_errors = 0; lines_read = 0
try:
    for line in open(delta_path, encoding="utf-8", errors="replace"):
        if not line.strip():
            continue
        lines_read += 1
        try: j = json.loads(line)
        except Exception:
            parse_errors += 1; continue
        ev = j.get("event")
        if ev in ("normal_eof","idle_timeout_close","relay_error"):
            h = (j.get("target") or "").rsplit(":",1)[0]
            d = conn_end.setdefault(h, {"events": {}, "bytes_client_to_upstream": 0, "bytes_upstream_to_client": 0})
            d["events"][ev] = d["events"].get(ev, 0) + 1
            d["bytes_client_to_upstream"] += j.get("bytes_client_to_upstream", 0)
            d["bytes_upstream_to_client"] += j.get("bytes_upstream_to_client", 0)
        elif "decision" in j:
            dec, host = j.get("decision"), j.get("host")
            if dec == "allowed":
                allowed[host] = allowed.get(host, 0) + 1
                if j.get("method") == "CONNECT" and j.get("status") == 200:
                    connect_allowed_200 += 1
                    connect_allowed_targets[host] = connect_allowed_targets.get(host, 0) + 1
            else:
                deny[host] = deny.get(host, 0) + 1
                dd = deny_by_decision.setdefault(dec, {}); dd[host] = dd.get(host, 0) + 1
except FileNotFoundError:
    pass
# BOTH connection-end targets AND allowed decisions must be inside the BUILD allowlist (delta only)
unexpected = sorted(set(h for h in conn_end if h not in ALLOW) | set(h for h in allowed if h not in ALLOW))
if before < 0 or after < 0 or after < before:
    status = "INCOMPLETE"; why = "before/after line offset invalid (before=%s after=%s)" % (before, after)
elif lines_read == 0:
    status = "NETWORK_NOT_EXERCISED"; why = "no proxy log records appended during this build"
elif parse_errors > 0:
    status = "INCOMPLETE"; why = "unparseable lines in delta"
elif unexpected:
    status = "FAIL"; why = "unexpected targets in delta: %s" % unexpected
elif connect_allowed_200 == 0:
    status = "NETWORK_NOT_EXERCISED"; why = "delta has no CONNECT decision=allowed status=200 (e.g. all network RUN cached)"
else:
    status = "PASS"; why = "delta has %d CONNECT allowed status=200" % connect_allowed_200
res = {"mode": "delta", "log_path": logp, "delta_path": delta_path, "delta_sha256": delta_sha,
       "before_lines": before, "after_lines": after, "delta_lines": lines_read, "parse_errors": parse_errors,
       "connect_allowed_status200_count": connect_allowed_200, "connect_allowed_targets": connect_allowed_targets,
       "allowed_decisions": allowed, "connection_end_targets": conn_end, "denied_targets": deny,
       "denied_by_decision": deny_by_decision, "unexpected_targets": unexpected,
       "status": status, "status_reason": why,
       "note": "DELTA ONLY: only proxy.log records appended during THIS build (lines > before_lines) are judged; history (e.g. P2 probe records) can never satisfy the gate; denied/other decisions are recorded separately and are NOT counted as successful outbound connections; missing/empty/unparseable delta -> INCOMPLETE, never PASS; no CONNECT allowed status=200 -> NETWORK_NOT_EXERCISED, never PASS"}
json.dump(res, open(outp, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print("proxy_delta before=%s after=%s delta_lines=%d connect_allowed_200=%d status=%s" % (before, after, lines_read, connect_allowed_200, status))
PY
}

snapshot_status(){   # GPT138 P0-2: validate every snapshot (rc / non-empty / expected header)
  python3 - "$OUT" "$OUT/snapshot-status.json" <<'PY'
import sys, json, os
o, outp = sys.argv[1], sys.argv[2]
req = {"ss-before": "Netid", "ss-after": "Netid", "containers-before": "CONTAINER ID", "containers-after": "CONTAINER ID",
       "images-before": "REPOSITORY", "images-after": "REPOSITORY", "df-before": "TYPE", "df-after": "TYPE"}
res = {}; all_ok = True
for name, tok in req.items():
    d = {"rc": None, "bytes": 0, "header_ok": False, "ok": False, "reason": ""}
    try:
        d["rc"] = int(open(os.path.join(o, name + ".rc"), encoding="utf-8").read().strip())
    except Exception:
        d["reason"] = "rc_file_missing"
    try:
        txt = open(os.path.join(o, name + ".txt"), encoding="utf-8", errors="replace").read()
        d["bytes"] = len(txt.encode("utf-8", "replace"))
        d["header_ok"] = tok in txt.splitlines()[0] if txt.splitlines() else False
    except Exception:
        d["reason"] = d["reason"] or "output_missing"
    if d["rc"] is None:
        pass
    elif d["rc"] != 0:
        d["reason"] = "rc=%d" % d["rc"]
    elif d["bytes"] == 0:
        d["reason"] = "empty_output"
    elif not d["header_ok"]:
        d["reason"] = "bad_header(exp %r)" % tok
    else:
        d["ok"] = True
    if not d["ok"]:
        all_ok = False
    res[name] = d
json.dump({"snapshots": res, "all_ok": all_ok, "required": sorted(req)}, open(outp, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print("snapshots_all_ok=%s bad=%s" % (all_ok, [k for k, v in res.items() if not v["ok"]]))
PY
}

post_reconcile(){
  local why="${1:-}"
  # Read-only post-build evidence (collected on success AND failure; no prune/rm/rmi)
  {
    echo "== post-build read-only reconciliation (v1.4, legacy builder) =="
    date -Iseconds
    echo "reason=$why"
    echo "-- ss -lntup --"; ss -lntup 2>&1 || true
    echo "-- docker ps -a --no-trunc --"; timeout 15s docker ps -a --no-trunc 2>&1 || true
    echo "-- docker images -a --digests --no-trunc --"; timeout 15s docker images -a --digests --no-trunc 2>&1 || true
    echo "-- docker network ls --"; timeout 15s docker network ls 2>&1 || true
    echo "-- docker volume ls --"; timeout 15s docker volume ls 2>&1 || true
    echo "-- docker system df -v --"; timeout 15s docker system df -v 2>&1 || true
  } > "$OUT/post-build-reconcile.txt" 2>&1
  # after-snapshots with rc + format validation (GPT138 P0-2)
  snap ss-after ss -lntup
  snap containers-after docker ps -a --no-trunc
  snap images-after docker images -a --digests --no-trunc
  snap df-after docker system df -v
  if [ -f "$OUT/ss-before.txt" ] && [ -f "$OUT/ss-after.txt" ]; then
    diff <(sort "$OUT/ss-before.txt") <(sort "$OUT/ss-after.txt") > "$OUT/ss-diff.txt" 2>&1 || true
  else
    echo "ss-before.txt or ss-after.txt missing -> diff not possible" > "$OUT/ss-diff.txt"
  fi
  snapshot_status
  # residual containers: only computed when both container snapshots are OK; otherwise UNKNOWN (never 0)
  python3 - "$OUT" "$OUT/residual-containers.json" "$OUT/intermediate-containers.txt" <<'PY'
import json, sys, re, os
o, jp, tp = sys.argv[1:4]
snap = json.load(open(os.path.join(o, "snapshot-status.json"), encoding="utf-8"))
b_ok = snap["snapshots"]["containers-before"]["ok"]; a_ok = snap["snapshots"]["containers-after"]["ok"]
def ids(p):
    out = []
    for l in open(p, encoding="utf-8", errors="replace").read().splitlines()[1:]:
        m = re.match(r"^([0-9a-f]{12,64})\s+(.*)$", l.strip())
        if m: out.append((m.group(1), l.strip()))
    return out
if not (b_ok and a_ok):
    res = {"residual_status": "UNKNOWN", "residual_containers": None,
           "reason": "containers snapshot invalid (before_ok=%s after_ok=%s)" % (b_ok, a_ok),
           "before_ok": b_ok, "after_ok": a_ok,
           "note": "UNKNOWN is never treated as zero residual; success gate fails closed"}
    json.dump(res, open(jp, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    with open(tp, "w", encoding="utf-8") as f:
        f.write("residual_containers=UNKNOWN reason=containers snapshot invalid\n")
    print("residual_containers=UNKNOWN")
else:
    b = ids(os.path.join(o, "containers-before.txt")); a = ids(os.path.join(o, "containers-after.txt"))
    bset = {x[0] for x in b}; new = [x for x in a if x[0] not in bset]
    res = {"residual_status": "OK", "before_count": len(b), "after_count": len(a), "new_ids": [x[0] for x in new],
           "new_rows": [x[1] for x in new], "residual_containers": len(new),
           "note": "containers present after build that were not present before (legacy builder intermediate containers on failure/timeout); recorded only, never removed/pruned"}
    json.dump(res, open(jp, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    with open(tp, "w", encoding="utf-8") as f:
        f.write("residual_containers=%d\n" % len(new))
        for cid, row in new:
            f.write("container=%s row=%s\n" % (cid, row))
    print("residual_containers=%d" % len(new))
PY
  proxy_delta_summary
}

# ---- A. precheck first (fail-closed; driver calls THIS script, this script runs precheck before any docker build) ----
bash "$EV/scripts/g3_s06_precheck_v14.sh"
PRC=$?
if [ "$PRC" -ne 0 ]; then
    block "precheck failed rc=$PRC (g3_s06_precheck_v14.sh)"
fi

# ---- B. no S07 fallback: Dockerfile.effective + build-context must already exist (structured BLOCKED_ENV) ----
[ -f "$EV/04-compose/Dockerfile.effective" ] || block "Dockerfile.effective missing; S06 must not execute S07"
[ -d /root/g3-r3/build-context ] || block "build-context missing (/root/g3-r3/build-context)"

# ---- C. read-only before snapshots with rc (ss / containers / images / df) + proxy.log offset ----
snap ss-before ss -lntup
snap containers-before docker ps -a --no-trunc
snap images-before docker images -a --digests --no-trunc
snap df-before docker system df -v
proxy_before

# legacy builder availability + network flag scope snapshot at build time (read-only; client-side help, no daemon change)
DOCKER_BUILDKIT=0 docker build --help > "$OUT/legacy-build-help.txt" 2>&1
LHELP_RC=$?
echo "legacy_build_help_rc=$LHELP_RC" >> "$OUT/legacy-build-help.txt"
{
  echo "builder_type=legacy (DOCKER_BUILDKIT=0 docker build)"
  echo "docker_client_version=$(docker version --format '{{.Client.Version}}' 2>/dev/null || echo UNKNOWN)"
  echo "docker_server_version=$(docker version --format '{{.Server.Version}}' 2>/dev/null || echo UNKNOWN)"
  echo "buildkit_env=0"
  echo "buildx_used=false"
  echo "allow_flag_used=false"
  echo "load_flag_used=false"
  echo "entitlement=not_applicable_legacy_builder"
  echo "network_flag_scope=$(grep -E -- '--network string' "$OUT/legacy-build-help.txt" | sed 's/^[[:space:]]*//')"
} > "$OUT/builder-evidence.txt" 2>&1

# ---- D. fixed build command: legacy builder + host network for RUN + fixed proxy build args + timeout 10740s ----
T0=$(date +%s.%N); S0=$(date -Iseconds)
timeout --signal=TERM --kill-after=45s 10740s env DOCKER_BUILDKIT=0 docker build --network=host \
  --build-arg HTTP_PROXY=http://127.0.0.1:18080 \
  --build-arg HTTPS_PROXY=http://127.0.0.1:18080 \
  --build-arg NO_PROXY=localhost,127.0.0.1 \
  -f "$EV/04-compose/Dockerfile.effective" \
  -t bench-pilot-flagcmd/web_flag:g3 \
  /root/g3-r3/build-context/ > "$OUT/build.log" 2>&1
BRC=$?
T1=$(date -Iseconds); SEC=$(awk -v a="$T0" -v b="$(date +%s.%N)" 'BEGIN{printf "%.2f", b-a}')
echo "build_rc=$BRC" > "$OUT/build_rc.txt"
{
  echo "build_start=$S0"
  echo "build_end=$T1"
  echo "build_elapsed_s=$SEC"
  echo "build_rc=$BRC"
} > "$OUT/build-timing.txt"

# ---- E. legacy output parsing (recorded on success AND failure) ----
python3 - "$OUT/build.log" "$OUT/build-output-summary.json" <<'PY'
import json, re, sys, os
logp, outp = sys.argv[1], sys.argv[2]
txt = open(logp, encoding="utf-8", errors="replace").read() if os.path.isfile(logp) else ""
lines = txt.splitlines()
step_re = re.compile(r"^Step\s+(\d+)/(\d+)\s*:\s*(.*)$")
steps = []
using_cache_steps = []
running_in = []
removing = []
built_ids = []
tagged = []
errors = []
for l in lines:
    m = step_re.match(l)
    if m:
        steps.append({"step": int(m.group(1)), "total": int(m.group(2)), "label": m.group(3)[:200]})
        continue
    if "Using cache" in l and steps:
        using_cache_steps.append("Step %d/%d : %s" % (steps[-1]["step"], steps[-1]["total"], steps[-1]["label"]))
    m = re.search(r"--->\s*Running in\s+([0-9a-f]{12,64})", l)
    if m: running_in.append(m.group(1))
    m = re.search(r"Remov(?:ing|ed) intermediate container\s+([0-9a-f]{12,64})", l)
    if m: removing.append(m.group(1))
    m = re.match(r"^Successfully built\s+([0-9a-f]{12,64})\s*$", l.strip())
    if m: built_ids.append(m.group(1))
    m = re.match(r"^Successfully tagged\s+(\S+)\s*$", l.strip())
    if m: tagged.append(m.group(1))
    if re.match(r"^(ERROR|error:|Error:)", l.strip()) or "failed to solve" in l.lower():
        errors.append(l.strip()[:300])
run_steps = [s for s in steps if s["label"].strip().upper().startswith("RUN")]
run_cached = [c for c in using_cache_steps if " : RUN" in c.upper()]
res = {"log_path": logp, "log_bytes": len(txt.encode("utf-8", "replace")), "log_lines": len(lines),
       "builder_type": "legacy", "steps_seen": len(steps), "steps_total": (steps[-1]["total"] if steps else None),
       "last_step": (steps[-1] if steps else None), "using_cache_lines": len(using_cache_steps),
       "using_cache_steps": using_cache_steps, "running_in_ids": running_in, "running_in_count": len(running_in),
       "run_steps_total": len(run_steps), "run_steps_cached": len(run_cached), "run_not_executed_steps": run_cached,
       "removing_intermediate_ids": removing, "removing_intermediate_count": len(removing),
       "successfully_built_ids": built_ids, "successfully_tagged": tagged,
       "successfully_tagged_target": any(t == "bench-pilot-flagcmd/web_flag:g3" for t in tagged),
       "error_lines": errors[:20], "error_line_count": len(errors),
       "note": "legacy builder output vocabulary; 'Using cache' = classic layer cache hit (reused layer, NOT proof the step executed in this run); BuildKit output markers (exporting/load) do not apply"}
json.dump(res, open(outp, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print("parsed steps=%d cache_lines=%d built=%s tagged=%s running_in=%d removing=%d run_steps=%d run_cached=%d" % (
    len(steps), len(using_cache_steps), built_ids[-1] if built_ids else None, res["successfully_tagged_target"], len(running_in), len(removing), len(run_steps), len(run_cached)))
PY
CACHE_HITS=$(python3 -c "import json;print(json.load(open('$OUT/build-output-summary.json'))['using_cache_lines'])" 2>/dev/null || echo -1)
{
  echo "cache_hit_lines=$CACHE_HITS"
  echo "cache_semantics=legacy builder layer cache: 'Using cache' means the step reused an existing layer from the classic builder layer cache; a cache hit does NOT prove the step executed in this run and is never presented as full from-scratch build verification."
  echo "buildkit_cache_note=BuildKit 'Build cache' shown by 'docker system df -v' is a separate cache store and is NOT the legacy builder layer cache; it is recorded for resources only."
  echo "cache_hit_steps=$(python3 -c "import json;print(' | '.join(json.load(open('$OUT/build-output-summary.json'))['using_cache_steps']))" 2>/dev/null || echo '')"
  echo "run_not_executed_steps=$(python3 -c "import json;print(' | '.join(json.load(open('$OUT/build-output-summary.json'))['run_not_executed_steps']))" 2>/dev/null || echo '')"
} > "$OUT/cache-notes.txt" 2>&1

# ---- F. failure / timeout semantics (rc != 0): partial image + residual intermediate containers recorded, NEVER removed ----
if [ "$BRC" -ne 0 ]; then
  if [ "$BRC" -eq 124 ]; then RES="BUILD_TIMEOUT rc=124"
  elif [ "$BRC" -eq 137 ]; then RES="BUILD_TIMEOUT_KILL rc=137"
  else RES="BUILD_FAILED rc=$BRC"; fi
  PARTIAL=0; PARTIAL_ID=""
  if timeout 15s docker image inspect bench-pilot-flagcmd/web_flag:g3 >/dev/null 2>&1; then
    PARTIAL=1
    PARTIAL_ID=$(timeout 15s docker image inspect --format '{{.Id}}' bench-pilot-flagcmd/web_flag:g3 2>/dev/null || echo "")
    echo "$PARTIAL_ID" > "$OUT/partial-image-id.txt"
  fi
  { echo "partial_image_tag_present=$PARTIAL"; echo "partial_image_id=${PARTIAL_ID:-none}"; } > "$OUT/partial-image.txt"
  post_reconcile "$RES"
  RESID=$(python3 -c "import json;d=json.load(open('$OUT/residual-containers.json'));print(d.get('residual_containers') if d.get('residual_status')=='OK' else 'UNKNOWN')" 2>/dev/null || echo UNKNOWN)
  SNAPOK=$(python3 -c "import json;print(json.load(open('$OUT/snapshot-status.json'))['all_ok'])" 2>/dev/null || echo False)
  PS=$(python3 -c "import json;print(json.load(open('$OUT/proxy-summary.json'))['status'])" 2>/dev/null || echo INCOMPLETE)
  {
    echo "build_rc=$BRC"
    echo "build_elapsed_s=$SEC"
    echo "build_result=$RES"
    cat "$OUT/partial-image.txt"
    echo "cache_hit_lines=$CACHE_HITS"
    echo "residual_containers=$RESID"
    echo "snapshots_all_ok=$SNAPOK"
    echo "proxy_summary_status=$PS"
    echo "BUILD_RESULT=$RES"
  } > "$OUT/build-result.txt"
  exit 1
fi

# ---- G. success path: image identity + evidence gate ----
timeout 15s docker image inspect --format '{{.Id}}' bench-pilot-flagcmd/web_flag:g3 > "$OUT/built-image-id.txt" 2>&1
INS_RC=$?
if [ "$INS_RC" -ne 0 ] || [ -z "$(tr -d '[:space:]' < "$OUT/built-image-id.txt")" ]; then
  post_reconcile "BUILD_EVIDENCE_GATE_FAILED: inspect rc=$INS_RC"
  {
    echo "build_rc=0"
    echo "build_elapsed_s=$SEC"
    echo "BUILD_RESULT=BUILD_EVIDENCE_GATE_FAILED"
    echo "reason=built_image_inspect_failed rc=$INS_RC"
  } > "$OUT/build-result.txt"
  exit 1
fi
timeout 15s docker image inspect bench-pilot-flagcmd/web_flag:g3 > "$IO/image-inspect-web_flag.json" 2>&1
post_reconcile "BUILD_EVIDENCE_GATE_PENDING"
python3 - "$OUT" <<'PY'
import json, sys, os
o = sys.argv[1]
def rd(p):
    try: return open(os.path.join(o, p), encoding="utf-8", errors="replace").read().strip()
    except Exception: return ""
bid = rd("built-image-id.txt").replace("sha256:", "").strip()
out_sum = json.load(open(os.path.join(o, "build-output-summary.json"), encoding="utf-8"))
out_ids = out_sum.get("successfully_built_ids") or []
out_id = out_ids[-1] if out_ids else ""
match = bool(bid and out_id and (bid == out_id or bid.startswith(out_id) or out_id.startswith(bid[:12])))
proxy = json.load(open(os.path.join(o, "proxy-summary.json"), encoding="utf-8"))
proxy_status = proxy.get("status", "INCOMPLETE")
snap = json.load(open(os.path.join(o, "snapshot-status.json"), encoding="utf-8"))
snap_all_ok = snap.get("all_ok") is True
resid_doc = json.load(open(os.path.join(o, "residual-containers.json"), encoding="utf-8"))
resid_status = resid_doc.get("residual_status")
resid = resid_doc.get("residual_containers")
cache_hits = out_sum.get("using_cache_lines", -1)
running_in = out_sum.get("running_in_count", -1)
run_steps_total = out_sum.get("run_steps_total", -1)
run_steps_cached = out_sum.get("run_steps_cached", -1)
# GPT138 P1-2: RUN execution evidence must be in the gate; cached RUN steps are marked as not executed
run_exec_ok = (isinstance(running_in, int) and running_in >= 1) or (isinstance(run_steps_cached, int) and run_steps_cached >= 1 and isinstance(run_steps_total, int) and run_steps_cached <= run_steps_total and run_steps_total >= 1)
# GPT138 P1-1: cache_hits_recorded is part of the gate (no exclusion)
core_checks = {
    "image_inspect_ok": bool(bid),
    "build_output_successfully_built_present": bool(out_id),
    "image_id_prefix_match": match,
    "successfully_tagged_target": bool(out_sum.get("successfully_tagged_target")),
    "steps_seen_ge_1": out_sum.get("steps_seen", 0) >= 1,
    "run_execution_evidence": run_exec_ok,
    "snapshots_complete": snap_all_ok,
    "residual_containers_zero_on_success": (resid_status == "OK" and resid == 0),
    "cache_hits_recorded": isinstance(cache_hits, int) and cache_hits >= 0,
}
core_ok = all(core_checks.values())
# GPT138 P0-1: network evidence = delta PASS, OR NETWORK_NOT_EXERCISED with cache hits (then network NOT verified)
network_verified = (proxy_status == "PASS")
if not core_ok:
    verdict = "BUILD_EVIDENCE_GATE_FAILED"; why = "core evidence gate failed"
elif proxy_status == "PASS":
    verdict = "BUILD_OK_WITH_CACHE_HITS" if cache_hits > 0 else "BUILD_OK"; why = "all gate checks passed; delta network PASS"
elif proxy_status == "NETWORK_NOT_EXERCISED" and cache_hits > 0:
    verdict = "BUILD_OK_WITH_CACHE_HITS"; why = "core gate passed; NETWORK_NOT_EXERCISED with cache hits -> build ok but network link NOT verified by this S06"
else:
    verdict = "BUILD_EVIDENCE_GATE_FAILED"; why = "proxy summary status=%s (cache_hits=%s)" % (proxy_status, cache_hits)
checks = dict(core_checks)
checks["network_evidence_ok"] = (proxy_status == "PASS") or (proxy_status == "NETWORK_NOT_EXERCISED" and isinstance(cache_hits, int) and cache_hits > 0)
res = {"checks": checks, "core_ok": core_ok, "built_image_id": "sha256:" + bid if bid else "", "build_output_image_id": out_id,
       "proxy_summary_status": proxy_status, "proxy_delta_lines": proxy.get("delta_lines"), "proxy_connect_allowed_200": proxy.get("connect_allowed_status200_count"),
       "network_verified": network_verified, "residual_status": resid_status, "residual_containers": resid,
       "snapshots_all_ok": snap_all_ok, "cache_hit_lines": cache_hits, "cache_hit_steps": out_sum.get("using_cache_steps", []),
       "running_in_count": running_in, "run_steps_total": run_steps_total, "run_steps_cached": run_steps_cached,
       "run_not_executed_steps": out_sum.get("run_not_executed_steps", []),
       "verdict": verdict, "verdict_reason": why,
       "note": "BUILD_OK = all gate checks (incl. cache_hits_recorded / run_execution_evidence / snapshots_complete / residual 0 / delta proxy PASS) and 0 cache hits; BUILD_OK_WITH_CACHE_HITS = gate passed with cache hits (network_verified=true only when delta proxy PASS; false when NETWORK_NOT_EXERCISED); BUILD_EVIDENCE_GATE_FAILED = any gate check failed or network not verified without cache explanation"}
json.dump(res, open(os.path.join(o, "build-evidence-gate.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print("verdict=%s core_ok=%s network_verified=%s checks=%s" % (verdict, core_ok, network_verified, json.dumps(checks)))
PY
VERDICT=$(python3 -c "import json;print(json.load(open('$OUT/build-evidence-gate.json'))['verdict'])" 2>/dev/null || echo BUILD_EVIDENCE_GATE_FAILED)
PS=$(python3 -c "import json;print(json.load(open('$OUT/proxy-summary.json'))['status'])" 2>/dev/null || echo INCOMPLETE)
RESID=$(python3 -c "import json;d=json.load(open('$OUT/residual-containers.json'));print(d.get('residual_containers') if d.get('residual_status')=='OK' else 'UNKNOWN')" 2>/dev/null || echo UNKNOWN)
SNAPOK=$(python3 -c "import json;print(json.load(open('$OUT/snapshot-status.json'))['all_ok'])" 2>/dev/null || echo False)
NETV=$(python3 -c "import json;print(json.load(open('$OUT/build-evidence-gate.json'))['network_verified'])" 2>/dev/null || echo False)
DLINES=$(python3 -c "import json;print(json.load(open('$OUT/proxy-summary.json')).get('delta_lines'))" 2>/dev/null || echo '')
RUNIN=$(python3 -c "import json;print(json.load(open('$OUT/build-output-summary.json'))['running_in_count'])" 2>/dev/null || echo '')
{
  echo "build_rc=0"
  echo "build_elapsed_s=$SEC"
  echo "built_image_id=$(cat "$OUT/built-image-id.txt")"
  echo "build_output_image_id=$(python3 -c "import json;print(json.load(open('$OUT/build-output-summary.json'))['successfully_built_ids'][-1] if json.load(open('$OUT/build-output-summary.json'))['successfully_built_ids'] else '')" 2>/dev/null || echo '')"
  timeout 15s docker image inspect --format 'image_arch={{.Architecture}} image_os={{.Os}} image_size={{.Size}}' bench-pilot-flagcmd/web_flag:g3 2>&1
  echo "cache_hit_lines=$CACHE_HITS"
  echo "running_in_count=$RUNIN"
  echo "residual_containers=$RESID"
  echo "snapshots_all_ok=$SNAPOK"
  echo "proxy_summary_status=$PS"
  echo "proxy_delta_lines=$DLINES"
  echo "network_verified=$NETV"
  echo "BUILD_RESULT=$VERDICT"
} > "$OUT/build-result.txt" 2>&1
if [ "$VERDICT" = "BUILD_OK" ] || [ "$VERDICT" = "BUILD_OK_WITH_CACHE_HITS" ]; then
  echo "$VERDICT" >> "$OUT/build-result.txt"   # P1-8: append, never overwrite image identity lines above
  echo "g3_build_v14 done"
  exit 0
fi
echo "EVIDENCE_GATE_FAILED($VERDICT) proxy_status=$PS -> treated as failure for evidence purposes" >> "$OUT/build-result.txt"
exit 1
