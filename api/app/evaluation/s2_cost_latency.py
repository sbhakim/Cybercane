"""
S2: measured cost, latency, and external exposure per email (descriptive; protocol fixed before the run).

100 DataPhish test emails (seed-42 split, sample seed 20261005); the first 50 are also sent to the LLM.
CC-cloud: redaction -> text-embedding-3-small call -> exact kNN over train phishing -> Phase 1 rules (DNS off).
CC-local: the same with bge-base-en-v1.5 on CPU. LLM: Llama 3.3 70B with the zero-shot prompt (as B13).
Sequential, single process; pin with taskset to keep timings clean.

  CYBERCANE_LLM_MODEL=meta-llama/llama-3.3-70b-instruct CYBERCANE_LLM_QUANT=fp8 OMP_NUM_THREADS=8 \
    PYTHONPATH=api python -m app.evaluation.s2_cost_latency
"""
from __future__ import annotations

import json
import os
import time
from datetime import datetime

import numpy as np
import pandas as pd

from app.evaluation import llm_zero_shot as L
from app.evaluation.b13_second_llm import CACHE as LLAMA_CACHE
from app.evaluation.pilot_c1_shift import WS, load
from app.evaluation.r2_benign_shift import EMBED
from app.pipeline.deterministic import score_email
from app.pipeline.pii import redact
from app.privacy.boundary import sanitize_for_external, truncate_for_embedding

N, N_LLM, SEED = 100, 50, 20261005
EMB_PRICE = 0.02 / 1e6           # USD per token, text-embedding-3-small list price


def pct(x):
    x = np.asarray(x, float)
    return dict(p50=float(np.percentile(x, 50)), p95=float(np.percentile(x, 95)), mean=float(x.mean()))


def corpus(embed: str) -> np.ndarray:
    xs = []
    for fam in ("dataphish", "nazsa"):
        d = load(fam, "train", "phish", embed, seed=42)
        xs.append(d.attrs["X"][d.y.values == 1])
    X = np.vstack(xs).astype(np.float32)
    return X / np.linalg.norm(X, axis=1, keepdims=True)


def knn(q: np.ndarray, X: np.ndarray, k: int = 8):
    s = X @ (q / np.linalg.norm(q)); top = np.sort(np.partition(s, -k)[-k:])[::-1]
    return 0.65 * top[0] + 0.35 * top[:3].mean()


def main():
    assert L.MODEL == "meta-llama/llama-3.3-70b-instruct", "set CYBERCANE_LLM_MODEL as in B13"
    out = WS / "reports_v2" / f"s2_cost_latency_{datetime.now():%Y%m%d_%H%M%S}"; out.mkdir(parents=True)
    d = load("dataphish", "test", "phish", EMBED, seed=42).sample(N, random_state=SEED).reset_index(drop=True)
    from openai import OpenAI
    from sentence_transformers import SentenceTransformer
    oa = OpenAI(api_key=os.environ["OPENAI_API_KEY"])
    bge = SentenceTransformer("BAAI/bge-base-en-v1.5", device="cpu")
    Xc, Xl = corpus(EMBED), corpus("bge-base-en-v1.5")
    try:
        import tiktoken; enc = tiktoken.get_encoding("cl100k_base"); ntok = lambda t: len(enc.encode(t))
    except Exception:
        ntok = lambda t: len(t) / 4.0
    # warm-up (model loading is excluded from per-email timings)
    sanitize_for_external(d.subject[0], d.body[0]); bge.encode(["warm up"]); oa.embeddings.create(model=EMBED, input=["warm up"])

    rows = []
    for i, r in d.iterrows():
        t0 = time.perf_counter(); text, _ = sanitize_for_external(r.subject, r.body)
        t1 = time.perf_counter(); emb_in = truncate_for_embedding(text)
        v = np.asarray(oa.embeddings.create(model=EMBED, input=[emb_in]).data[0].embedding, np.float32)
        t2 = time.perf_counter(); knn(v, Xc)
        t3 = time.perf_counter(); score_email(sender=str(r.sender or ""), subject=r.subject, body=redact(r.body)[0],
                                              url_flag=int(r.urls), allowed_brand_domains=[], enable_dns_checks=False)
        t4 = time.perf_counter(); vl = bge.encode([emb_in])[0]
        t5 = time.perf_counter(); knn(vl, Xl)
        t6 = time.perf_counter()
        rows.append(dict(redact=t1 - t0, embed_cloud=t2 - t1, knn=t3 - t2, rules=t4 - t3, embed_local=t5 - t4, knn_local=t6 - t5,
                         emb_tokens=ntok(emb_in), exposed_cc=len(emb_in), exposed_llm=len(L.PROMPT.format(email=text[:L.MAX_CHARS]))))
    df = pd.DataFrame(rows)
    df["cc_cloud_total"] = df.redact + df.embed_cloud + df.knn + df.rules
    df["cc_local_total"] = df.redact + df.embed_local + df.knn_local + df.rules

    key, lat, cost = os.environ["OPENROUTER_API_KEY"], [], []
    for i in range(N_LLM):
        text, _ = sanitize_for_external(d.subject[i], d.body[i])
        t0 = time.perf_counter(); resp = L._call(key, text); lat.append(time.perf_counter() - t0)
        cost.append(float(resp.get("usage", {}).get("cost") or 0.0))
    b13 = pd.DataFrame([json.loads(l) for l in LLAMA_CACHE.read_text().splitlines()])
    b13 = b13[b13.status == "ok"]

    res = dict(
        n=N, n_llm=N_LLM, threads=os.environ.get("OMP_NUM_THREADS"),
        latency_s={c: pct(df[c]) for c in ("redact", "embed_cloud", "knn", "rules", "embed_local", "knn_local", "cc_cloud_total", "cc_local_total")}
        | {"llm_call": pct(lat)},
        usd_per_million_emails=dict(cc_cloud=float(df.emb_tokens.mean() * EMB_PRICE * 1e6), cc_local=0.0,
                                    llm_from_b13_cache=float(b13.cost.mean() * 1e6), llm_this_run=float(np.mean(cost) * 1e6)),
        b13_calls=len(b13), exposed_chars=dict(cc_cloud=pct(df.exposed_cc), cc_local=0, llm=pct(df.exposed_llm)),
        this_run_llm_cost_usd=float(np.sum(cost)))
    df.to_csv(out / "per_email.csv", index=False); (out / "s2_results.json").write_text(json.dumps(res, indent=1))
    print(json.dumps(res, indent=1)); print("wrote", out)


if __name__ == "__main__":
    main()
