"""
S6: fusing CyberCane with a strong zero-shot LLM (Llama 3.3 70B). Protocol fixed before the run.

Same ECDF fusion as E1 (each score mapped through the ECDF of source-validation legitimate mail, then averaged),
now with the B13 Llama scores (no provider calls). R2 forward shift, three sources, five seeds.
Reports the calibrated 1%-budget operating point and the oracle frontier on the target (recall at a realized FPR,
pAUC <= 2%), for the fusion, Llama alone, and CyberCane alone.

  CUDA_VISIBLE_DEVICES="" PYTHONPATH=api python -m app.evaluation.s6_fusion_llama
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

from app.evaluation.b13_second_llm import CACHE as LLAMA_CACHE
from app.evaluation.e1_e2_gap_closing import ecdf, eval_scores
from app.evaluation.frontier_f1 import recall_at_fpr
from app.evaluation.pilot_c1_shift import WS, fit_scorers
from app.evaluation.r2_benign_shift import BENIGN, benign, dataphish, decontaminate, nazario
from app.evaluation.r5_style_shift import concat

LEVELS = (0.005, 0.01, 0.02)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, nargs="+", default=[42, 1, 2, 3, 4])
    args = ap.parse_args()
    out = WS / "reports_v2" / f"s6_fusion_llama_{datetime.now():%Y%m%d_%H%M%S}"
    out.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(0)
    llm = pd.DataFrame([json.loads(l) for l in LLAMA_CACHE.read_text().splitlines()])
    llm = llm[llm.status == "ok"].drop_duplicates("row_uid", keep="last").set_index("row_uid").prob

    rows, front = [], []
    for seed in args.seeds:
        dp_test = dataphish("test", seed)
        for pair in BENIGN:
            src_tr = concat(nazario("train", seed), benign(pair, "train", seed))
            src_va = concat(nazario("val", seed), benign(pair, "val", seed))
            tgt, _ = decontaminate(dp_test, src_tr)
            score = fit_scorers(src_tr)
            ccv, cct = score(src_va)["CC_full"], score(tgt)["CC_full"]
            lv = llm.reindex(src_va.row_uid).values.astype(float)
            lt = llm.reindex(tgt.row_uid).values.astype(float)
            assert not np.isnan(lv).any() and not np.isnan(lt).any(), f"missing Llama scores ({pair}, seed {seed})"
            neg = src_va.y.values == 0
            f_cc, f_llm = ecdf(ccv[neg]), ecdf(lv[neg])
            sv = {"CC_full": ccv, "Llama": lv, "Fusion": 0.5 * (f_cc(ccv) + f_llm(lv))}
            st = {"CC_full": cct, "Llama": lt, "Fusion": 0.5 * (f_cc(cct) + f_llm(lt))}
            rows += eval_scores("S6", pair, seed, sv, st, src_va, tgt, rng)
            yt = tgt.y.values
            for m, s in st.items():
                front.append(dict(seed=seed, pair=pair, method=m, pauc2=roc_auc_score(yt, s, max_fpr=0.02),
                                  **{f"recall_at_{lv_}": recall_at_fpr(yt, s, lv_) for lv_ in LEVELS}))
            print(f"seed {seed} {pair}: done", flush=True)

    res, fr = pd.DataFrame(rows), pd.DataFrame(front)
    res.to_csv(out / "results.csv", index=False); fr.to_csv(out / "frontier.csv", index=False)
    fm = fr.groupby(["pair", "method"]).mean(numeric_only=True)
    s6a = {p: dict(fusion=float(fm.loc[(p, "Fusion"), "recall_at_0.01"]), llama=float(fm.loc[(p, "Llama"), "recall_at_0.01"]),
                   cc=float(fm.loc[(p, "CC_full"), "recall_at_0.01"])) for p in BENIGN}
    for p in BENIGN:
        s6a[p]["met"] = s6a[p]["fusion"] >= s6a[p]["llama"] + 0.03
    g = res[(res.rule == "budget") & (res.budget == 0.01)].groupby(["pair", "method"])[["test_fpr", "recall"]].mean()
    s6b = {p: dict(fpr=float(g.loc[(p, "Fusion"), "test_fpr"]), recall=float(g.loc[(p, "Fusion"), "recall"])) for p in BENIGN}
    verdict = dict(S6a_recall_at_1pct_realized=s6a, S6a=sum(v["met"] for v in s6a.values()) >= 2,
                   S6b_calibrated=s6b, S6b=sum(v["fpr"] <= 0.02 for v in s6b.values()) >= 2)
    (out / "run_manifest.json").write_text(json.dumps(dict(purpose="S6 fusion with Llama 3.3 70B", seeds=args.seeds,
                                                           criterion=verdict), indent=2, default=float))
    print(fm.round(4).to_string()); print(g.round(4).to_string())
    print("CRITERION", json.dumps(verdict, default=float)); print("wrote", out)


if __name__ == "__main__":
    main()
