"""Tools the agents call. All heavy data work lives here, never in a prompt."""
import json
import os
import re
from pathlib import Path

import numpy as np
import pandas as pd
from crewai.tools import tool

ROOT = Path(__file__).resolve().parent.parent
RAW = os.environ.get("IDS_DATA", str(ROOT / "ml/dev_raw.csv"))
CLEAN = str(ROOT / "crew/clean.parquet")
CHUNK = 200_000
CLASS = "Traffic Subtype"
LABEL = "Label"


def _chunks(path=RAW, **kw):
    return pd.read_csv(path, chunksize=CHUNK, low_memory=False, **kw)


@tool("profile_data")
def profile_data() -> str:
    """Summarise the raw IDS capture: row count, class balance, missing values,
    duplicate rows and useless columns. Returns JSON. Call this before cleaning."""
    rows = dups = 0
    counts = pd.Series(dtype="float64")
    nulls = pd.Series(dtype="float64")
    nuniq = {}
    for ch in _chunks():
        rows += len(ch)
        dups += int(ch.duplicated().sum())
        counts = counts.add(ch[CLASS].value_counts(), fill_value=0)
        nulls = nulls.add(ch.isna().sum(), fill_value=0)
        for c in ch.columns:
            nuniq.setdefault(c, set()).update(ch[c].unique()[:50])
    counts = counts.astype(int).sort_values(ascending=False)
    benign = int(counts[[c for c in counts.index if c in BENIGN_SUBTYPES]].sum())
    return json.dumps({
        "rows": rows,
        "columns": len(nulls),
        "duplicate_rows_within_chunks": dups,
        "class_counts": counts.to_dict(),
        "benign_rows": benign,
        "malicious_rows": rows - benign,
        "constant_columns": sorted(c for c, v in nuniq.items() if len(v) == 1),
        "columns_with_nulls": {k: int(v) for k, v in nulls.items() if v},
        "identifier_columns": ID_COLS,
    }, indent=1)


BENIGN_SUBTYPES = ["Audio", "Video HTTP", "Video RTP", "Video UDP", "Text", "Background"]
ID_COLS = ["Flow ID", "Src IP", "Src Port", "Dst IP", "Timestamp"]


@tool("clean_data")
def clean_data(cap_per_class: int, drop_columns: list) -> str:
    """Reduce and balance the capture. Keeps at most cap_per_class rows of every
    Traffic Subtype so rare attacks survive, drops the named columns, removes
    duplicates and infinities, and writes the cleaned dataset to disk.
    Returns JSON describing what was kept."""
    # the LLM picks these arguments, so validate them like any untrusted input
    if not 2_000 <= cap_per_class <= 100_000:
        return json.dumps({"error": "cap_per_class must be between 2000 and 100000",
                           "you_passed": cap_per_class})
    header = pd.read_csv(RAW, nrows=0).columns.tolist()
    unknown = [c for c in drop_columns if c not in header]
    if unknown:
        return json.dumps({"error": "these columns do not exist in the capture",
                           "unknown_columns": unknown, "valid_columns": header})
    counts = pd.Series(dtype="float64")
    for ch in _chunks(usecols=[CLASS]):
        counts = counts.add(ch[CLASS].value_counts(), fill_value=0)
    keep_p = (cap_per_class / counts).clip(upper=1.0)

    rng = np.random.default_rng(0)
    parts = []
    for ch in _chunks():
        parts.append(ch[rng.random(len(ch)) < ch[CLASS].map(keep_p).to_numpy()])
    df = pd.concat(parts, ignore_index=True)

    # identifiers stay in the file for the Correlator; training excludes them later
    protected = set(ID_COLS) | {CLASS, LABEL, "Traffic Type"}
    dropped = set(drop_columns) - protected
    keep_cols = [c for c in df.columns if c not in dropped]
    df = df[keep_cols].replace([np.inf, -np.inf], np.nan)
    before = len(df)
    df = df.drop_duplicates().reset_index(drop=True)
    df.to_parquet(CLEAN, index=False)
    return json.dumps({
        "written_to": CLEAN,
        "rows": len(df),
        "duplicates_removed": before - len(df),
        "columns_kept": len(df.columns),
        "columns_dropped": sorted(dropped),
        "kept_for_correlation_not_training": ID_COLS,
        "class_counts": df[CLASS].value_counts().to_dict(),
    }, indent=1)


@tool("correlate_events")
def correlate_events(window_minutes: int, top_n: int) -> str:
    """Group the cleaned flows by source host and time window to expose attack
    chains: port scans, floods and repeated login attempts against one target.
    Returns JSON with the top_n most suspicious groups and their evidence."""
    df = pd.read_parquet(CLEAN)
    ts = pd.to_datetime(df["Timestamp"], format="%d/%m/%Y %I:%M:%S %p",
                        errors="coerce", dayfirst=True)
    df = df.assign(window=ts.dt.floor(f"{window_minutes}min"))

    g = df.groupby(["Src IP", "Dst IP", "window"], observed=True)
    agg = g.agg(flows=("Dst Port", "size"),
                distinct_dst_ports=("Dst Port", "nunique"),
                fwd_bytes=("Total Length of Fwd Packet", "sum"),
                subtypes=(CLASS, lambda s: sorted(set(s))[:5]),
                malicious=(LABEL, lambda s: int((s != "Benign").sum()))).reset_index()
    # a scan hits many ports, a flood hammers one -- both stand out on these two axes
    agg["score"] = agg["distinct_dst_ports"] * 10 + agg["flows"]
    top = agg.nlargest(top_n, "score")

    out = [{"src_ip": r["Src IP"], "dst_ip": r["Dst IP"],
            "window_start": str(r["window"]), "flows": int(r["flows"]),
            "distinct_dst_ports": int(r["distinct_dst_ports"]),
            "fwd_bytes": int(r["fwd_bytes"]), "malicious_flows": int(r["malicious"]),
            "subtypes": r["subtypes"]} for _, r in top.iterrows()]
    return json.dumps({"window_minutes": window_minutes,
                       "groups_total": len(agg), "top_groups": out}, indent=1)


@tool("detect_threats")
def detect_threats(top_n: int) -> str:
    """Classify every cleaned flow with the trained RandomForest model and return the
    strongest detected threats, grouped by attacker, victim and attack family, with the
    model's confidence and how well it agrees with the dataset's own labels."""
    import joblib

    bundle = joblib.load(ROOT / "ml/model.joblib")
    model, feats = bundle["model"], bundle["features"]
    df = pd.read_parquet(CLEAN)

    X = (df.reindex(columns=feats).apply(pd.to_numeric, errors="coerce")
           .replace([np.inf, -np.inf], np.nan).fillna(0))
    proba = model.predict_proba(X)
    df = df.assign(predicted=model.classes_[proba.argmax(1)], confidence=proba.max(1))

    # string timestamps sort lexicographically, which breaks AM/PM and date order
    df = df.assign(ts=pd.to_datetime(df["Timestamp"], format="%d/%m/%Y %I:%M:%S %p",
                                     errors="coerce", dayfirst=True))
    truth = df["Traffic Type"].where(df[LABEL] != "Benign", "Benign")
    threats = df[df["predicted"] != "Benign"]
    g = threats.groupby(["Src IP", "Dst IP", "predicted"], observed=True)
    agg = g.agg(flows=("confidence", "size"), mean_confidence=("confidence", "mean"),
                distinct_dst_ports=("Dst Port", "nunique"),
                first_seen=("ts", "min"), last_seen=("ts", "max"),
                subtypes=(CLASS, lambda s: sorted(set(s))[:4])).reset_index()

    out = [{"attacker": r["Src IP"], "victim": r["Dst IP"], "attack_family": r["predicted"],
            "flows": int(r["flows"]), "mean_confidence": round(float(r["mean_confidence"]), 3),
            "distinct_dst_ports": int(r["distinct_dst_ports"]),
            "first_seen": str(r["first_seen"]), "last_seen": str(r["last_seen"]),
            "labelled_subtypes": r["subtypes"]}
           for _, r in agg.nlargest(top_n, "flows").iterrows()]
    return json.dumps({
        "flows_scored": len(df),
        "flagged_as_attack": int((df["predicted"] != "Benign").sum()),
        "agreement_with_dataset_labels": round(float((df["predicted"] == truth).mean()), 4),
        "top_threats": out}, indent=1)


@tool("write_incident_report")
def write_incident_report(markdown: str) -> str:
    """Save the finished incident report. Pass the complete report as markdown text."""
    md = markdown.strip()
    if md.startswith("```"):                       # models like to fence their output
        md = re.sub(r"^```[a-z]*\n|\n```$", "", md).strip()
    path = ROOT / "crew/incident_report.md"
    path.write_text(md)
    return json.dumps({"written_to": str(path), "characters": len(md)})
