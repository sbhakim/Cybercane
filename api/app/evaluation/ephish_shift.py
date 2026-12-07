"""
EP1: external deployment test on E-PhishLLM (revision; protocol fixed before the run).

E-PhishLLM (Pajola et al., AISec 2025) is used only as a deployment target. Source = the paper's primary
setting (Nazario phishing + SpamAssassin legitimate, seed splits 42/1/2/3/4), local embedder
(bge-base-en-v1.5), redactor v2.2 as in all cached detection results, Phase 1 with DNS off.

Label-cue normalization: every "<<...>>" placeholder (phishing rows only) and every "[URL]" token
(legitimate rows only) is replaced by the same neutral link in both classes before any processing.
Target rows are grouped (exact + near-duplicate union-find) and decontaminated against the source
training split (char TF-IDF cosine >= 0.80), as everywhere in the paper.

  CUDA_VISIBLE_DEVICES="" PYTHONPATH=api python -m app.evaluation.ephish_shift \
      --data <WS>/datasets/ephishllm/ephishLLM.json --redactor <path to redactor v2.2 .py>
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

import app.evaluation.r2_benign_shift as r2
from app.evaluation.build_splits_v2 import assign_groups
from app.evaluation.embed_cache_v2 import CACHE, _embed_local
from app.evaluation.frontier_f1 import recall_at_fpr
from app.evaluation.label_policy import task_label
from app.evaluation.pilot_c1_shift import PHASE1_SIGNAL, WS
from app.evaluation.r5_style_shift import concat
from app.pipeline.deterministic import score_email
from app.pipeline.pii import redact

LOCAL = "bge-base-en-v1.5"
LOCAL_MODEL = "BAAI/bge-base-en-v1.5"
NEUTRAL_LINK = "https://example.com/"
PLACEHOLDER = re.compile(r"<<[^<>]{1,80}>>|\[URL\]")
DP_LOCAL_RECALL = 0.608   # Table 7: local-embedder CyberCane recall, SpamAssassin calibration (H-E2 reference)


def load_redactor(path: str):
    spec = importlib.util.spec_from_file_location("redactor_pinned", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod          # dataclasses need the module registered
    spec.loader.exec_module(mod)
    return mod


def load_target(data: str, red) -> tuple[pd.DataFrame, dict]:
    raw = json.loads(Path(data).read_text(encoding="utf-8"))
    rows, n_ph = [], {0: 0, 1: 0}
    for r in raw:
        if r.get("Language") != "en":
            continue
        subj, body = str(r.get("Subject") or ""), str(r.get("Body") or "")
        k = len(PLACEHOLDER.findall(subj)) + len(PLACEHOLDER.findall(body))
        n_ph[int(r["type"])] += int(k > 0)
        subj, body = PLACEHOLDER.sub(NEUTRAL_LINK, subj), PLACEHOLDER.sub(NEUTRAL_LINK, body)
        rows.append(dict(source="ephishllm", sender="", subject=subj, body=body,
                         urls=int("http" in body.lower() or "www." in body.lower()),
                         fine="phishing" if int(r["type"]) == 1 else "legit", creator="LLM"))
    df, gstats = assign_groups(pd.DataFrame(rows))
    df["y"] = [task_label(f, "phish") for f in df.fine]
    df["cgroup"] = "ephish:" + df["group"].astype(str)
    # Sanitize exactly as the cached corpora were (boundary.sanitize_for_external with redactor v2.2).
    texts = []
    for s, b in zip(df.subject, df.body):
        rs, rep_s = red.redact_v2(s)
        rb, rep_b = red.redact_v2(b)
        assert rep_s.ner_used or rep_b.ner_used or not (s or b), "NER unavailable; refusing a mixed sanitization"
        texts.append(f"{rs}\n\n{rb}".strip()[:8000])
    df["sanitized"] = texts
    df["san_hash"] = [hashlib.sha256(t.encode()).hexdigest()[:24] for t in texts]
    cache = CACHE / f"emb_{LOCAL}_ephishllm.npz"
    if cache.exists() and (z := np.load(cache, allow_pickle=True))["hashes"].tolist() == df.san_hash.tolist():
        X = z["X"]
    else:
        X = _embed_local(texts, LOCAL_MODEL)
        X /= np.linalg.norm(X, axis=1, keepdims=True).clip(min=1e-12)
        np.savez(cache, X=X, hashes=np.array(df.san_hash.tolist(), dtype=object))
    df["phase1"] = [score_email(sender="", subject=s, body=redact(b)[0], url_flag=u, allowed_brand_domains=[],
                                enable_dns_checks=False).verdict for s, b, u in zip(df.subject, df.body, df.urls)]
    df.attrs["X"] = X
    meta = dict(english_rows=len(rows), placeholder_rows_by_class={"legit": n_ph[0], "phishing": n_ph[1]},
                rows_after_grouping=len(df), groups=int(df.group.nunique()), grouping=gstats,
                redactor_version=getattr(red, "REDACTOR_VERSION", "?"))
    return df.reset_index(drop=True), meta


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--redactor", required=True, help="path to the pinned redactor v2.2 source file")
    ap.add_argument("--seeds", type=int, nargs="+", default=[42, 1, 2, 3, 4])
    a = ap.parse_args()
    red = load_redactor(a.redactor)
    assert red.REDACTOR_VERSION == "2.2", red.REDACTOR_VERSION
    r2.EMBED = LOCAL                                   # loaders read the module global at call time
    out = WS / "reports_v2" / f"ephish_shift_{datetime.now():%Y%m%d_%H%M%S}"
    out.mkdir(parents=True, exist_ok=True)
    tgt_all, meta = load_target(a.data, red)
    print("target:", json.dumps(meta), flush=True)
    rng = np.random.default_rng(0)
    rows, extra, contam = [], [], []
    for seed in a.seeds:
        src_tr = concat(r2.nazario("train", seed), r2.benign("spamassassin", "train", seed))
        src_va = concat(r2.nazario("val", seed), r2.benign("spamassassin", "val", seed))
        tgt, dropped = r2.decontaminate(tgt_all, src_tr)
        sv, st = r2.all_scores(src_tr, [src_va, tgt])
        rows += r2.evaluate("forward", "spamassassin", seed, src_va, tgt, sv, st, rng)
        yt = tgt.y.values
        for m, s in st.items():
            extra.append(dict(seed=seed, method=m, auroc=roc_auc_score(yt, s), pauc2=roc_auc_score(yt, s, max_fpr=0.02),
                              oracle_recall_1pct=recall_at_fpr(yt, s, 0.01)))
        contam.append(dict(seed=seed, dropped=dropped, kept=len(tgt), kept_pos=int((yt == 1).sum()),
                           kept_neg=int((yt == 0).sum())))
        print(f"seed {seed}: kept {len(tgt)} (dropped {dropped})", flush=True)
    res = pd.DataFrame(rows)
    res.to_csv(out / "results.csv", index=False)
    pd.DataFrame(extra).to_csv(out / "ranking.csv", index=False)
    pd.DataFrame(contam).to_csv(out / "contamination.csv", index=False)

    g = res[(res.rule == "budget") & (res.budget == 0.01)]
    seeds_e1, seeds_e2 = 0, 0
    for _, h in g.groupby("seed"):
        h = h.set_index("method")
        seeds_e1 += int(h.loc["CC_full", "test_fpr"] < min(h.loc["B3_tfidf_lr", "test_fpr"], h.loc["B9_emb_lr", "test_fpr"]))
        seeds_e2 += int(abs(h.loc["CC_full", "recall"] - DP_LOCAL_RECALL) <= 0.10)
    one = g.groupby("method")[["test_fpr", "boot_lo", "boot_hi", "recall"]].mean()
    better = min(("B3_tfidf_lr", "B9_emb_lr"), key=lambda m: one.loc[m, "test_fpr"])
    sep = bool(one.loc["CC_full", "boot_hi"] < one.loc[better, "boot_lo"])
    verdict = dict(H_E1=dict(seeds_meeting=seeds_e1, ci_separated=sep, better_baseline=better, met=bool(seeds_e1 >= 4 and sep)),
                   H_E2=dict(seeds_meeting=seeds_e2, reference_recall=DP_LOCAL_RECALL, met=bool(seeds_e2 >= 4)))
    commit = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True,
                            cwd=Path(__file__).resolve().parents[3]).stdout.strip()
    dirty = bool(subprocess.run(["git", "status", "--porcelain"], capture_output=True, text=True,
                                cwd=Path(__file__).resolve().parents[3]).stdout.strip())
    (out / "run_manifest.json").write_text(json.dumps(dict(
        purpose="EP1 preregistered E-PhishLLM external deployment test (revision R1)",
        data=a.data, data_sha256=hashlib.sha256(Path(a.data).read_bytes()).hexdigest(), target=meta,
        source="nazario+spamassassin", seeds=a.seeds, embed=LOCAL, budgets=r2.BUDGETS, xdup=r2.XDUP,
        neutral_link=NEUTRAL_LINK, commit=commit, dirty=dirty, criterion=verdict), indent=2, default=str))
    print("CRITERION", json.dumps(verdict))
    print("wrote", out)


if __name__ == "__main__":
    main()
