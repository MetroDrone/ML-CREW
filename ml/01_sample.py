"""Pass 1: count classes in data.csv. Pass 2: stratified downsample to ml/sample.parquet."""
import sys
import numpy as np
import pandas as pd

SRC = sys.argv[1] if len(sys.argv) > 1 else "data.csv"
OUT = "ml/sample.parquet"
TARGET = 40_000          # max rows kept per Traffic Subtype
CHUNK = 500_000
CLASS = "Traffic Subtype"

counts = pd.Series(dtype="float64")
rows = 0
for ch in pd.read_csv(SRC, usecols=["Label", "Traffic Type", CLASS], chunksize=CHUNK):
    rows += len(ch)
    counts = counts.add(ch[CLASS].value_counts(), fill_value=0)
counts = counts.astype(int)
print(f"total rows: {rows:,}\n{counts.sort_values(ascending=False).to_string()}", flush=True)

keep_p = (TARGET / counts).clip(upper=1.0)
rng = np.random.default_rng(0)
parts = []
for ch in pd.read_csv(SRC, chunksize=CHUNK, low_memory=False):
    mask = rng.random(len(ch)) < ch[CLASS].map(keep_p).to_numpy()
    parts.append(ch[mask])

sample = pd.concat(parts, ignore_index=True)
sample.to_parquet(OUT, index=False)
print(f"\nsample: {len(sample):,} rows -> {OUT}")
print(sample[CLASS].value_counts().to_string())
