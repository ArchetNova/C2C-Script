#!/usr/bin/env python3
import argparse, time, json
from dataclasses import dataclass
from typing import List, Dict, Any, Optional, Tuple
import requests

import z3

# ===== constants from dist/appsettings.json =====
MBIG = 2147483647          # Int32.MaxValue
JACKPOT_MAX = 1_000_000
REDEEM_MAX  = 10_000_000
TICK_SAMPLES_PER_FRAME = 25  # 3 reels + 1 jackpot + 16 ints + 4 bytes + 1 redeem
BYTE_LEN = 4
INT_CNT = 16

# ===== helpers =====
def jget(base: str, path: str):
    url = base.rstrip("/") + path
    r = requests.get(url, timeout=5)
    r.raise_for_status()
    return r.json()

def jpost(base: str, path: str, body: dict):
    url = base.rstrip("/") + path
    r = requests.post(url, json=body, timeout=5)
    # server returns json on error too (like frontend js expects)
    try:
        data = r.json()
    except Exception:
        data = {"error": f"non-json response, status={r.status_code}", "text": r.text[:2000]}
    if r.status_code // 100 != 2:
        raise RuntimeError(f"HTTP {r.status_code}: {data}")
    return data

def hex_to_bytes(h: str) -> bytes:
    h = (h or "").strip()
    return bytes.fromhex(h)

def consecutive_suffix(frames: List[dict]) -> List[dict]:
    """Return the latest consecutive run (tickId increases by 1)."""
    if not frames: return []
    frames = sorted(frames, key=lambda f: f["tickId"])
    run = [frames[0]]
    best = [frames[0]]
    for f in frames[1:]:
        if f["tickId"] == run[-1]["tickId"] + 1:
            run.append(f)
        else:
            run = [f]
        if len(run) >= len(best):
            best = run
    return best

def collect_frames(base: str, want: int, verbose: bool) -> List[dict]:
    seen: Dict[int, dict] = {}
    # history size is 30; always ask 30 and take a consecutive suffix
    while True:
        rec = jget(base, "/api/recent/30")
        for f in rec:
            seen[f["tickId"]] = f
        frames = consecutive_suffix(list(seen.values()))
        if verbose:
            latest = frames[-1]["tickId"] if frames else None
            print(f"[*] have consecutive frames={len(frames)} latest={latest}", flush=True)
        if len(frames) >= want:
            return frames[-want:]
        time.sleep(0.35)

# ===== PRNG model: Compat / subtractive generator (55-state, +21 lag) =====
# We model InternalSample() only:
# ret = A[i] - A[j]; if ret < 0: ret += MBIG; A[i]=ret; i++, j++ (mod 55)
# NOTE: in Compat Random, (inextp = inext + 21), so j_t = i_t + 21 (mod 55).
# We don't need explicit j pointer; it's derived.

def z3_internal_sample(A: List[z3.ArithRef], idx_i: int) -> z3.ArithRef:
    """idx_i is 0..54. idx_j = idx_i+21 mod55. Returns out and updates A[idx_i]."""
    idx_j = (idx_i + 21) % 55
    sub = A[idx_i] - A[idx_j]
    out = z3.If(sub < 0, sub + MBIG, sub)
    A[idx_i] = out
    return out

def constrain_nextmax_exact(x: z3.ArithRef, maxv: int, outv: int) -> z3.BoolRef:
    """
    For maxv in {10, 1e6, 1e7} the .NET double path matches integer division in practice,
    so y = floor(x*maxv/MBIG). Constrain with integer inequalities:
      outv <= x*maxv/MBIG < outv+1
    => outv*MBIG <= x*maxv < (outv+1)*MBIG
    """
    return z3.And(x * maxv >= outv * MBIG, x * maxv < (outv + 1) * MBIG)

def build_and_solve(frames: List[dict], i_start_1based: int, timeout_ms: int, verbose: bool) -> Optional[Tuple[List[int], int]]:
    """
    i_start_1based: 1..55, meaning the *first* InternalSample in our window updates that index.
    Returns (A0_values[55], i_start_1based) if sat.
    """
    assert 1 <= i_start_1based <= 55
    slv = z3.Solver()
    slv.set("timeout", timeout_ms)

    # initial seedArray state at the start of our window
    A0 = [z3.Int(f"A0_{k+1}") for k in range(55)]
    for v in A0:
        slv.add(v >= 0, v < MBIG)

    # symbolic rolling state
    A = A0[:]  # will be updated (SSA style)
    outputs: List[z3.ArithRef] = []

    total_steps = len(frames) * TICK_SAMPLES_PER_FRAME
    # unroll internalSample for every consumed random draw in our collected window
    for t in range(total_steps):
        idx_i = ( (i_start_1based - 1) + t ) % 55  # 0..54
        out = z3_internal_sample(A, idx_i)
        outputs.append(out)

    # constrain observations per frame
    for fi, fr in enumerate(frames):
        base = fi * TICK_SAMPLES_PER_FRAME

        reels = fr["reels"]
        jackpot = fr["jackpotPreview"]
        sampleInts = fr["sampleInts"]
        sampleBytes = hex_to_bytes(fr["sampleBytesHex"])

        # (A) reels: Next(10) each
        for r in range(3):
            d = int(reels[r])
            slv.add(constrain_nextmax_exact(outputs[base + r], 10, d))

        # (B) jackpot: Next(JACKPOT_MAX)
        slv.add(constrain_nextmax_exact(outputs[base + 3], JACKPOT_MAX, int(jackpot)))

        # (C) sampleInts: likely Next(Int32.MaxValue) (double path can be off by -1 sometimes)
        if len(sampleInts) != INT_CNT:
            return None
        for k in range(INT_CNT):
            y = int(sampleInts[k])
            x = outputs[base + 4 + k]
            # allow exact or +1 (covers the double rounding case where int(double(x/MBIG)*MBIG) == x-1)
            if y + 1 < MBIG:
                slv.add(z3.Or(x == y, x == y + 1))
            else:
                slv.add(x == y)

        # (D) sample bytes: NextBytes(4) => byte = InternalSample() % 256
        if len(sampleBytes) != BYTE_LEN:
            return None
        for b in range(BYTE_LEN):
            x = outputs[base + 20 + b]
            bb = int(sampleBytes[b])
            q = z3.Int(f"q_{fi}_{b}")
            slv.add(q >= 0)
            slv.add(x == 256 * q + bb)  # avoids z3.Mod

    if verbose:
        print(f"[*] Z3 check i_start={i_start_1based} frames={len(frames)} timeout={timeout_ms}ms ...", flush=True)

    res = slv.check()
    if res != z3.sat:
        return None

    m = slv.model()
    A0_vals = [m.evaluate(A0[k]).as_long() for k in range(55)]
    return (A0_vals, i_start_1based)

# concrete simulator (for predicting redeem codes and verifying)
def internal_sample_py(A: List[int], idx_i: int) -> int:
    idx_j = (idx_i + 21) % 55
    sub = A[idx_i] - A[idx_j]
    if sub < 0:
        sub += MBIG
    A[idx_i] = sub
    return sub

def next_max_py(A: List[int], idx_i: int, maxv: int) -> Tuple[int, int]:
    x = internal_sample_py(A, idx_i)
    # for these maxv values, integer division matches .NET double path (empirically)
    y = (x * maxv) // MBIG
    idx_i = (idx_i + 1) % 55
    return y, idx_i

def next_int32max_observed_py(A: List[int], idx_i: int) -> Tuple[int, int]:
    # replicate the "double path can yield x or x-1" behavior by matching observed,
    # but for prediction we don't need it; redeem uses max <= 1e7.
    x = internal_sample_py(A, idx_i)
    idx_i = (idx_i + 1) % 55
    return x, idx_i

def verify_frames(A0_vals: List[int], i_start_1based: int, frames: List[dict], verbose: bool) -> bool:
    A = A0_vals[:]
    idx_i = (i_start_1based - 1) % 55
    ok = True
    for fr in frames:
        # reels
        for r in range(3):
            d, idx_i = next_max_py(A, idx_i, 10)
            if d != int(fr["reels"][r]):
                ok = False
        # jackpot
        jp, idx_i = next_max_py(A, idx_i, JACKPOT_MAX)
        if jp != int(fr["jackpotPreview"]):
            ok = False
        # sampleInts (we only do a weak check here because of rounding ambiguity)
        for k in range(INT_CNT):
            x, idx_i = next_int32max_observed_py(A, idx_i)
            y = int(fr["sampleInts"][k])
            if x != y and x != y + 1:
                ok = False
        # bytes
        sb = hex_to_bytes(fr["sampleBytesHex"])
        for b in range(BYTE_LEN):
            x = internal_sample_py(A, idx_i)
            idx_i = (idx_i + 1) % 55
            if (x % 256) != sb[b]:
                ok = False
        # redeem sample consumed (code not in frame, but it is consumed)
        _x = internal_sample_py(A, idx_i)
        idx_i = (idx_i + 1) % 55

    if verbose:
        print(f"[*] verification: {'OK' if ok else 'FAIL'}", flush=True)
    return ok

def predict_redeem_code_for_tick(A0_vals: List[int], i_start_1based: int, tick_index_from_start: int) -> int:
    """
    Predict redeem code for the tick at position tick_index_from_start in our window.
    tick_index_from_start = len(frames)-1 means latest collected tick.
    """
    A = A0_vals[:]
    idx_i = (i_start_1based - 1) % 55

    # advance through ticks until target
    for _ in range(tick_index_from_start):
        # consume 25 samples per tick (we don't need outputs here)
        for _ in range(TICK_SAMPLES_PER_FRAME):
            internal_sample_py(A, idx_i)
            idx_i = (idx_i + 1) % 55

    # now simulate one tick and compute redeem from the last sample (25th)
    # consume 24 samples first
    for _ in range(TICK_SAMPLES_PER_FRAME - 1):
        internal_sample_py(A, idx_i)
        idx_i = (idx_i + 1) % 55
    # 25th sample maps to redeem code
    x = internal_sample_py(A, idx_i)
    code = (x * REDEEM_MAX) // MBIG
    return code

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True, help="http://host:port")
    ap.add_argument("--collect", type=int, default=12, help="frames to use (<=30 recommended)")
    ap.add_argument("--timeout-ms", type=int, default=6000, help="Z3 timeout per i_start candidate")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--redeem-offset", type=int, default=0, help="0=latest tick in window, +1=next tick, etc (prediction-only)")
    args = ap.parse_args()

    frames = collect_frames(args.base, args.collect, verbose=args.verbose)
    # print a few frames as breadcrumb
    for f in frames[-3:]:
        print(f"[*] tickId={f['tickId']} unix={f['unixSeconds']} reels={f['reels']} jackpot={f['jackpotPreview']} bytes={f['sampleBytesHex']}", flush=True)

    # solve by brute i_start = 1..55
    sol = None
    for i_start in range(1, 56):
        sol = build_and_solve(frames, i_start, args.timeout_ms, verbose=args.verbose)
        if sol is not None:
            A0_vals, i0 = sol
            # verify quickly
            if not verify_frames(A0_vals, i0, frames, verbose=args.verbose):
                sol = None
                continue
            print(f"[+] SAT: recovered state (i_start={i0})", flush=True)
            break

    if sol is None:
        print("[!] Could not solve with current frames/timeout.", flush=True)
        print("    Try: increase --collect (<=30) OR increase --timeout-ms OR ensure frames are consecutive.", flush=True)
        return 2

    A0_vals, i0 = sol

    # choose target tick: latest in window (+ offset for prediction)
    target_index = (len(frames) - 1) + args.redeem_offset
    target_tickid = frames[-1]["tickId"] + args.redeem_offset
    code = predict_redeem_code_for_tick(A0_vals, i0, target_index)

    print(f"[+] Predicted redeem: tickId={target_tickid} code={code}", flush=True)

    # If offset==0, redeem immediately (most common)
    if args.redeem_offset == 0:
        try:
            res = jpost(args.base, "/api/redeem", {"tickId": int(target_tickid), "code": int(code)})
            print("[+] redeem response:", flush=True)
            print(json.dumps(res, indent=2), flush=True)
        except Exception as e:
            print(f"[!] redeem failed: {e}", flush=True)
            print("    Tip: try --redeem-offset 1 (predict next tick) and redeem manually in UI.", flush=True)
            return 3
    else:
        print("[*] offset != 0: prediction-only (not auto-redeem).", flush=True)

    return 0

if __name__ == "__main__":
    raise SystemExit(main())

