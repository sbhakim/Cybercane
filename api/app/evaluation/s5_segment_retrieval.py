"""
S5: segment-level retrieval as a defense against benign padding. Protocol fixed before the run.

CC_seg replaces CyberCane's whole-email neighbor signal by the maximum over the whole email and its ~500-character
segments (n = 0.65 top_sim + 0.35 avg_top3 against train phishing); the rest of the score is unchanged.
Evaluated in S4's exact setting (same padding pool, seed, ratios), so padded texts are identical to S4's.

  CUDA_VISIBLE_DEVICES="" PYTHONPATH=api python -m app.evaluation.s5_segment_retrieval
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd

from app.evaluation.embed_cache_v2 import _embed_openai
from app.evaluation.pilot_c1_shift import K, PHASE1_SIGNAL, WS, _topk_mean, fit_scorers
from app.evaluation.r2_benign_shift import BENIGN, EMBED, benign, dataphish, decontaminate, nazario
from app.evaluation.r5_style_shift import concat
from app.evaluation.replicate_c1 import thresholds
from app.evaluation.s4_padding_evasion import RATIOS, EmbCache, padded_frame, padding_pool

SEG, MIN_TAIL = 500, 150


class SegCache(EmbCache):
    """Same on-disk format as S4's cache, separate file."""
    def __init__(self, path: Path):
        self.path, self.d = path, {}
        if path.exists():
            for l in path.read_text().splitlines():
                r = json.loads(l); self.d[r["h"]] = np.asarray(r["v"], dtype=np.float32)

    def get(self, texts):
        hs = [hashlib.sha256(t.encode("utf-8", "replace")).hexdigest()[:32] for t in texts]
        todo = [(h, t) for h, t in dict(zip(hs, texts)).items() if h not in self.d]
        if todo:
            vecs = _embed_openai([t for _, t in todo], EMBED)
            with self.path.open("a") as f:
                for (h, _), v in zip(todo, vecs):
                    self.d[h] = v; f.write(json.dumps({"h": h, "v": [round(float(x), 7) for x in v]}) + "\n")
        return np.vstack([self.d[h] for h in hs]) if hs else np.zeros((0, 1536), np.float32)


def chunks(text: str) -> list[str]:
    out, buf = [], ""
    for tok in re.split(r"(\s+)", text):
        if len(buf) + len(tok) > SEG and buf.strip():
            out.append(buf); buf = ""
        buf += tok
    if buf.strip():
        if out and len(buf.strip()) < MIN_TAIL: out[-1] += buf
        else: out.append(buf)
    return [c.strip() for c in out if c.strip()]


def neighbor_signal(X: np.ndarray, pos: np.ndarray) -> np.ndarray:
    sp = _topk_mean(X @ pos.T, K)
    return 0.65 * sp[:, 0] + 0.35 * sp[:, :3].mean(axis=1)


def cc_seg(frame: pd.DataFrame, pos: np.ndarray, cache: SegCache) -> np.ndarray:
    n = neighbor_signal(frame.attrs["X"], pos)
    segs = [chunks(t) for t in frame.sanitized]
    flat = [c for s in segs for c in s if len(s) > 1]                 # single-chunk emails: the whole vector suffices
    if flat:
        ns = neighbor_signal(cache.get(flat), pos); k = 0
        for i, s in enumerate(segs):
            if len(s) > 1:
                n[i] = max(n[i], ns[k:k + len(s)].max()); k += len(s)
    p = frame.phase1.map(PHASE1_SIGNAL).values
    return np.clip(np.maximum(n, 0.7 * n + 0.3 * p), 0, 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, nargs="+", default=[42, 1, 2, 3, 4])
    args = ap.parse_args()
    out = WS / "reports_v2" / f"s5_segment_retrieval_{datetime.now():%Y%m%d_%H%M%S}"
    out.mkdir(parents=True, exist_ok=True)
    pcache, scache, rows = EmbCache(), SegCache(WS / "cache_v2" / "s5_segment_embeddings.jsonl"), []
    for seed in args.seeds:
        dp_test, pool = dataphish("test", seed), padding_pool(seed)
        for pair in BENIGN:
            src_tr = concat(nazario("train", seed), benign(pair, "train", seed))
            src_va = concat(nazario("val", seed), benign(pair, "val", seed))
            tgt, _ = decontaminate(dp_test, src_tr)
            pads = [padded_frame(tgt, r, pool, pcache, seed) for r in RATIOS]
            pos = src_tr.attrs["X"][src_tr.y.values == 1]
            score = fit_scorers(src_tr)
            yv, yt = src_va.y.values, tgt.y.values
            for name, fn in (("CC_full", lambda f: score(f)["CC_full"]), ("CC_seg", lambda f: cc_seg(f, pos, scache))):
                thr = thresholds(fn(src_va)[yv == 0], 0.01)["budget"]
                st = fn(tgt); clean = float((st[yt == 1] > thr).mean())
                rows.append(dict(seed=seed, pair=pair, detector=name, ratio=0.0, recall=clean, retention=1.0,
                                 test_fpr=float((st[yt == 0] > thr).mean())))
                for r, f in zip(RATIOS, pads):
                    sp = fn(f); rec = float((sp[yt == 1] > thr).mean())
                    rows.append(dict(seed=seed, pair=pair, detector=name, ratio=r, recall=rec, retention=rec / clean if clean else np.nan,
                                     test_fpr=float((sp[yt == 0] > thr).mean())))
            print(f"seed {seed} {pair}: done", flush=True)
    res = pd.DataFrame(rows); res.to_csv(out / "results.csv", index=False)
    s4 = pd.read_csv(sorted((WS / "reports_v2").glob("s4_padding_evasion_*"))[-1] / "results.csv")
    s4r1 = s4[s4.ratio == 1.0].groupby(["pair", "detector"]).retention.mean()
    r1 = res[res.ratio == 1.0].groupby(["pair", "detector"]).retention.mean()
    cl = res[res.ratio == 0.0].groupby(["pair", "detector"])[["test_fpr", "recall"]].mean()
    s5a = {p: dict(cc_seg=float(r1[(p, "CC_seg")]), best_trained=float(max(s4r1[(p, "B9_emb_lr")], s4r1[(p, "B10_knn_2class")]))) for p in BENIGN}
    s5b = {p: dict(seg_fpr=float(cl.loc[(p, "CC_seg"), "test_fpr"]), full_fpr=float(cl.loc[(p, "CC_full"), "test_fpr"]),
                   seg_rec=float(cl.loc[(p, "CC_seg"), "recall"]), full_rec=float(cl.loc[(p, "CC_full"), "recall"])) for p in BENIGN}
    for p in BENIGN:
        s5a[p]["met"] = s5a[p]["cc_seg"] >= s5a[p]["best_trained"]
        s5b[p]["met"] = s5b[p]["seg_fpr"] <= s5b[p]["full_fpr"] + 0.005 and s5b[p]["seg_rec"] >= s5b[p]["full_rec"] - 0.02
    verdict = dict(S5a=sum(v["met"] for v in s5a.values()) >= 2, S5a_detail=s5a, S5b=sum(v["met"] for v in s5b.values()) >= 2, S5b_detail=s5b)
    (out / "run_manifest.json").write_text(json.dumps(dict(purpose="S5 segment-level retrieval", seeds=args.seeds, seg=SEG,
                                                           min_tail=MIN_TAIL, criterion=verdict), indent=2, default=float))
    print(res.groupby(["pair", "detector", "ratio"]).recall.mean().unstack("ratio").round(3).to_string())
    print("CRITERION", json.dumps(verdict, default=float)); print("wrote", out)


if __name__ == "__main__":
    main()
