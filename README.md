# ML-CREW

Multi-agent system for cyber analysis — university project, two parts:

1. **Classic ML** — flow-based attack classifier (≥70% accuracy required).
2. **Agentic** — a five-agent CrewAI crew that does the same job, reusing the trained
   model as a tool, and ends with a written incident report.

## Data

`data.csv` (5 GB, 8,656,767 rows, 84 columns) — CICFlowMeter-style flow records.
Not in git. Key columns: `Label` (Benign/Malicious), `Traffic Type`, `Traffic Subtype`
(32 values), plus 80 numeric flow statistics.

Only **1,301 rows are benign** (Audio/Video/Text/Background traffic types). Everything
else is an attack, so plain Benign-vs-Attack accuracy is meaningless (99.98% by guessing).

## Setup

Python 3.10+ and a virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate              # Windows: .venv\Scripts\activate
pip install pandas scikit-learn joblib pyarrow crewai
```

A local LLM via [Ollama](https://ollama.com/download) — install it for your platform, then:

```bash
ollama serve                           # skip if it already runs as a service
ollama pull qwen2.5:7b
```

If you cannot install system-wide, Ollama also ships a plain archive per platform on its
GitHub releases page that extracts anywhere and needs no root. Verify the download against
the release's `sha256sum.txt`; a truncated archive fails at extraction with a confusing error.

Place `data.csv` in the project root, or point `IDS_DATA` at it wherever it lives.

## Part 1 — ML pipeline

```bash
python ml/01_sample.py    # data.csv -> ml/sample.parquet (two full passes, minutes)
python ml/02_train.py     # -> ml/model.joblib, ml/report.txt
```

### How `01_sample.py` works

The file is never loaded whole — everything streams through
`pd.read_csv(..., chunksize=500_000)`, one DataFrame at a time.

**Pass 1 — count.** Reads only the three label columns and accumulates `value_counts()`
per chunk into a running `Series`, giving exact class sizes for all 8.6M rows.

**Pass 2 — sample.** Those counts become a per-class keep-probability, applied as one
vectorised draw per chunk:

```python
keep_p = (TARGET / counts).clip(upper=1.0)                              # TARGET = 40_000
mask   = rng.random(len(ch)) < ch["Traffic Subtype"].map(keep_p).to_numpy()
```

A 1M-row class gets p=0.04; a 9-row class gets p=1.0 and survives intact. That is
stratified downsampling in a single streaming pass, seeded for reproducibility, and it is
what satisfies "every type of attack remains represented".

### How `02_train.py` works

1. **Target.** `Traffic Type` alone would scatter benign traffic across four tiny classes
   (Audio 190, Video 870, Text 209, Background 32), so benign rows are folded together:
   `y = df["Traffic Type"].where(df["Label"] != "Benign", "Benign")` →
   `Benign / Bruteforce / DoS / Information Gathering / Mirai`.
2. **Feature matrix.** Drops the identifier and label columns, coerces the rest with
   `pd.to_numeric(errors="coerce")`, maps `±inf → NaN → 0` (rate columns divide by a zero
   duration), and drops single-valued columns, which cannot split anything. 74 remain.
3. **De-duplication.** `~X.assign(_y=y).duplicated()`, on features *and* label together.
   DoS floods emit byte-identical flows; without this the same row lands in train and test
   and inflates the score.
4. **Split and fit.** 70/30 `train_test_split(stratify=y)`, then
   `RandomForestClassifier(n_estimators=200, class_weight="balanced")`. `balanced`
   reweights by inverse class frequency, which keeps the 1,301 benign rows from being
   ignored next to 400k DoS rows — this is why SMOTE was not needed.
5. **Output.** `ml/report.txt` (accuracy, balanced accuracy, per-class precision/recall,
   confusion matrix, top-20 importances) and `ml/model.joblib`, storing
   `{"model": clf, "features": [...]}` so feature order is reproducible at inference.
   Ends in `assert acc >= 0.70`, so a regression fails loudly.

**Result: 99.82% accuracy, 99.46% balanced accuracy, 74 features.** Top feature is
`Dst Port` — kept deliberately, it identifies the targeted service (23 Telnet, 53 DNS).
`ml/report_with_srcport.txt` is the same run with `Src Port` included (99.75%), kept to
show the feature choice changed nothing.

## Part 2 — CrewAI crew

```bash
cd crew && CREW_MODEL=ollama/qwen2.5:7b python crew.py
```

Configurable via environment: `CREW_MODEL` (any Ollama or LiteLLM model id),
`OLLAMA_HOST` (default `http://localhost:11434`), `IDS_DATA` (input capture).

Reads `ml/dev_raw.csv` by default (a 552k-row slice, fast to iterate on — it is
`ml/sample.parquet` written back out as CSV). Point at the real capture with
`IDS_DATA=/path/to/data.csv`; the code path is identical, the tool calls just take longer.

```
ml/dev_raw.csv ──> [Data Cleaner] ──profile_data()──> stats JSON ──┐
                        │                                          │ model picks
                        └──clean_data(cap, drop_cols) <────────────┘ arguments
                                   │
                                   v
                          crew/clean.parquet
                                   │
                   [Correlator] ──correlate_events(window, top_n)──> attack chains
                                   │
                   [Detector]   ──detect_threats(top_n)──> ml/model.joblib scores
                                   │                       every flow
                   [Explainer]  ──(no tools, reasons over the detections)
                                   │
                   [Corresponder] ──write_incident_report(markdown)
                                   │
                                   v
                       crew/incident_report.md
```

| Agent | Tools | Decides |
|---|---|---|
| Data Cleaner | `profile_data`, `clean_data` | cap per class, which columns to drop |
| Correlator | `correlate_events` | time window size, reads the attack chains |
| Detector | `detect_threats` | how many threats to pull, flags low-confidence hits |
| Explainer | — | what the detections mean in plain language |
| Corresponder | `write_incident_report` | structure and content of the final report |

### The execution loop

CrewAI runs a ReAct loop per task: the agent's role/goal/backstory, the task description
and the JSON schema of its tools go into the prompt; the model answers with either a tool
call or a final answer; a tool call is executed in Python and its return value appended to
the conversation; repeat until a final answer or `max_iter=5`. `Process.sequential` runs
the tasks in order, and `context=[clean_task]` splices the Cleaner's final answer into the
Correlator's prompt — the only thing passed between the two agents.

**All heavy data work lives in the tools, never in a prompt.** 8.6M rows cannot fit in any
context window; the LLM sees only compact JSON summaries and chooses the arguments. That
reasoning trace is the gradeable part.

### What each tool actually does

**`profile_data()`** — one chunked pass accumulating row count, duplicates, per-subtype
`value_counts()`, per-column nulls, and a running set of distinct values used to flag
constant columns. Returns ~1 kB of JSON — the agent's entire view of the data.

**`clean_data(cap_per_class, drop_columns)`** — both arguments come from the model, so both
are validated first: `cap_per_class` must be 2,000–100,000, and every name in
`drop_columns` must exist in the CSV header, otherwise the tool returns
`{"error": ..., "valid_columns": [...]}` and the agent gets another turn to fix it.
Then the same two-pass keep-probability trick as `01_sample.py`, followed by column
dropping, `±inf → NaN`, `drop_duplicates()`, and a write to `crew/clean.parquet`.
Returns rows written, duplicates removed, columns kept/dropped and the new class histogram.

**`correlate_events(window_minutes, top_n)`** — parses `Timestamp`, floors it to the
requested window with `dt.floor`, groups by `(Src IP, Dst IP, window)` and aggregates flow
count, distinct destination ports, forward bytes, subtypes seen and malicious flow count.
Ranking is deliberately crude and explainable:

```python
agg["score"] = agg["distinct_dst_ports"] * 10 + agg["flows"]
```

Port breadth is weighted 10× because a scan touching 6,754 ports is a different beast from
a flood hammering one port 1,019 times — and the two separate cleanly on those axes. Only
the top N groups are serialised, so the agent reads ~15 rows instead of 98,000.

**`detect_threats(top_n)`** — this is where part 1 is reused. Loads `ml/model.joblib`,
reindexes the cleaned flows onto the stored feature list (so column order and any missing
column are handled), runs `predict_proba`, and keeps the arg-max class and its probability
as the confidence. Non-benign flows are grouped by `(Src IP, Dst IP, predicted family)`
and summarised with flow count, mean confidence, port spread, first/last seen and the
dataset's own subtype labels. It also returns `agreement_with_dataset_labels` — the share
of flows where the model's prediction matches the ground truth — which was **0.9964** on
the last run, so the Detector is genuinely the part-1 classifier doing the work.

**`write_incident_report(markdown)`** — saves the Corresponder's markdown to
`crew/incident_report.md`, stripping the ``` fences models like to wrap output in.

`clean_data` validates its arguments because the LLM is untrusted input: out-of-range caps
and non-existent column names come back as errors listing valid options. qwen2.5:7b hits
this guardrail (tries `cap_per_class=1000`), reads the error and self-corrects.
qwen2.5:3b is too weak — it invents column names and never recovers.

Two settings matter for a local model and both caused real failures:

- **Context window.** Ollama defaults to a small context; the Corresponder receives two
  prior task outputs and overflows it, which surfaces as `EmptyLLMResponseError`. Create a
  variant with a bigger window and use that:
  `printf 'FROM qwen2.5:7b\nPARAMETER num_ctx 16384\n' > Modelfile && ollama create qwen2.5:7b-16k -f Modelfile`
- **Request timeout.** LiteLLM defaults to 600s. A long report on CPU exceeds that, the
  call fails, the agent retries, and it loops forever. `crew.py` sets `timeout=3600`.

Identifier columns stay in `crew/clean.parquet` even if the agent asks to drop them; the
Correlator needs IPs and timestamps. Training excludes them separately.

## Known limits

- Random train/test split puts flows from one attack session in both halves, so 99.8% is
  optimistic. A time-based split would be more honest.
- Some `Timestamp` values are 1970 dates — the capture device's clock was unset. Time
  windows are consistent within a session, not across them.
- Tools are verified on the 552k-row slice, not end-to-end on the full capture.
- A full five-agent run takes roughly an hour on CPU; the report generation dominates.
- The Corresponder sometimes mislabels a card (e.g. a "Mirai" family whose subtypes are all
  Bruteforce). The tool output is correct — the 7B model's prose is the weak link, which is
  the expected ceiling for a local model.
