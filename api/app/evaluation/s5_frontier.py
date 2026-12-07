"""
S5 follow-up (descriptive): is segment-level retrieval a better ranker, or only a more conservative threshold?
Oracle frontier on the clean target (recall at realized FPR, pAUC <= 2%) for CC_full and CC_seg; all embeddings
come from the S5 caches, so no provider calls.

  CUDA_VISIBLE_DEVICES="" PYTHONPATH=api python -m app.evaluation.s5_frontier
"""
import json
from datetime import datetime

import pandas as pd
from sklearn.metrics import roc_auc_score

from app.evaluation.frontier_f1 import recall_at_fpr
from app.evaluation.pilot_c1_shift import WS, fit_scorers
from app.evaluation.r2_benign_shift import BENIGN, benign, dataphish, decontaminate, nazario
from app.evaluation.r5_style_shift import concat
from app.evaluation.s5_segment_retrieval import SegCache, cc_seg

rows = []
cache = SegCache(WS / "cache_v2" / "s5_segment_embeddings.jsonl")
for seed in (42, 1, 2, 3, 4):
    dp = dataphish("test", seed)
    for pair in BENIGN:
        tr = concat(nazario("train", seed), benign(pair, "train", seed))
        tgt, _ = decontaminate(dp, tr)
        pos, y = tr.attrs["X"][tr.y.values == 1], tgt.y.values
        for name, s in (("CC_full", fit_scorers(tr)(tgt)["CC_full"]), ("CC_seg", cc_seg(tgt, pos, cache))):
            rows.append(dict(seed=seed, pair=pair, method=name, pauc2=roc_auc_score(y, s, max_fpr=0.02),
                             auroc=roc_auc_score(y, s), **{f"recall_at_{l}": recall_at_fpr(y, s, l) for l in (0.005, 0.01, 0.02)}))
        print(seed, pair, "done", flush=True)
out = WS / "reports_v2" / f"s5_frontier_{datetime.now():%Y%m%d_%H%M%S}"; out.mkdir(parents=True)
r = pd.DataFrame(rows); r.to_csv(out / "frontier.csv", index=False)
print(r.groupby(["pair", "method"]).mean(numeric_only=True).drop(columns="seed").round(4).to_string()); print("wrote", out)
