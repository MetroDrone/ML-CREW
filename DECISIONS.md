# Engineering Decisions — ML-CREW

Why this project is built the way it is. Each entry states the decision, the reason, and
what was rejected. Written for review, not as a tutorial.

---

## 1. Understanding the data before choosing anything

**Decision.** Count the whole capture before writing a single model.

**Why.** The first pass revealed the fact that shaped every later decision: of 8,656,767
flows, only **1,301 are benign**. Everything else is an attack.

**Consequence.** The obvious reading of the brief — "detect dangerous traffic", a
Benign-vs-Attack classifier — is meaningless here. A model that always answers "attack"
scores 99.98% without learning anything, and would have passed the 70% bar. We would have
shipped a number that collapses under the first question asked about it.

**What we did instead.** Classify the *attack family*:
`Benign / Bruteforce / DoS / Information Gathering / Mirai`. Five classes, all non-trivial,
and the benign class is still present as the hardest case. Benign rows are identified by
`Label`, not `Traffic Type` — they carry Audio/Video/Text/Background there, which would
otherwise scatter them across four classes of 32 to 870 rows each.

---

## 2. Streaming instead of loading

**Decision.** Every pass over the capture uses `pd.read_csv(..., chunksize=...)`.

**Why.** The file is 5 GB of text. Loading it whole is possible on some machines and not on
others, and the project should not depend on which. Chunked reading makes the code
indifferent to the size of the input, which is also why the same tools work unchanged on
the 552k-row development slice and the full capture.

**Rejected.** Dask or Spark — a dependency and a new execution model to learn, for a
problem two `for` loops over chunks already solve. Also rejected: loading a fixed first N
rows, because the file is ordered by capture session and the first rows are all benign
audio traffic.

---

## 3. Stratified downsampling by keep-probability

**Decision.** Two passes — count classes, then keep each row with probability
`min(1, 40000 / class_size)`.

**Why.** The brief requires reducing volume *and* keeping every attack type represented.
These pull against each other: uniform sampling at the rate needed to shrink 8.6M rows
would erase the 9-row `DoS ICMP` class entirely. The keep-probability does both at once —
a 1M-row class is cut to 4%, a 9-row class is kept whole — in a single streaming pass, with
one vectorised random draw per chunk rather than a Python loop over rows.

**Rejected.** `sklearn`'s resampling utilities and `df.groupby().sample()`, both of which
need the full frame in memory first, which is the thing we are avoiding.

---

## 4. Feature selection, and the part that will be questioned

**Decision.** Drop `Flow ID`, `Src IP`, `Dst IP`, `Timestamp`, `Src Port` and all constant
columns. Keep `Dst Port`. 74 features remain.

**Why.** The identifiers describe *this lab's topology*, not attacker behaviour. A model
that learns "192.168.1.70 is the attacker" has learned the test set, not intrusion
detection, and is worthless on any other network. `Src Port` is ephemeral and
client-chosen — the same reasoning applies, even though it ranked as the second most
important feature when included.

`Dst Port` is kept deliberately, because it carries real signal: it names the *targeted
service* (23 for Telnet brute force, 53 for DNS). The distinction is attacker-controlled
identity (drop) versus victim-side service identity (keep).

**Evidence that this was not a cosmetic choice.** The pipeline was run both ways and both
reports are in the repo: 99.75% with `Src Port` (`ml/report_with_srcport.txt`), 99.82%
without (`ml/report.txt`). Removing the questionable feature cost nothing, which is the
strongest possible argument for removing it.

---

## 5. De-duplication before the split

**Decision.** `~X.assign(_y=y).duplicated()` — drop duplicates on features *and* label,
before `train_test_split`.

**Why.** DoS floods emit byte-identical flow records in the thousands. Without this, the
same row appears in both train and test, and the model is scored on rows it memorised.
It is the single cheapest guard against a fraudulent-looking accuracy, and the brief lists
"redundancy" as a cleaning requirement anyway. 427 to 2,703 rows removed depending on cap.

---

## 6. RandomForest, and no SMOTE

**Decision.** `RandomForestClassifier(n_estimators=200, class_weight="balanced")`.

**Why RandomForest.** The task promises questions about our choices, so interpretability is
part of the requirement, not a nicety. RandomForest gives `feature_importances_` for free —
that is how we can state that `Dst Port` is the top feature and defend keeping it. It needs
no scaling, handles 74 mixed-scale numeric features, trains in minutes on CPU, and is the
standard baseline for flow-based IDS work.

**Why not a neural network or gradient boosting.** No evidence they were needed. The bar is
70% and the first honest attempt reached 99.8%. Reaching for something heavier would have
added training time and removed the explainability we specifically need.

**Why `class_weight="balanced"` instead of SMOTE.** The brief suggests SMOTE or GANs if
benign samples are too few. They are few — 1,301. But `balanced` reweights by inverse class
frequency and achieved 97.9% recall on that class, so the benign rows are demonstrably not
being ignored. SMOTE would have meant synthesising ~400,000 fake benign flows from 1,301
real ones, a ratio at which the synthetic points are interpolation artefacts rather than
plausible traffic. We would be measuring our generator, not our detector. The simpler
mechanism worked, so the complex one was not added.

---

## 7. The agentic part: tools do the work, the model decides

**Decision.** All data processing lives in Python tools. The LLM only reads summaries and
chooses arguments.

**Why.** This is the central design decision of part 2, and it is forced by arithmetic:
8.6M rows × 84 columns is far beyond any context window. There is no prompt that cleans
this data. The deck's own definition — "Tool: a piece of code that can be used by the Agent
to solve a problem" — exists for this reason.

But a tool call with hard-coded arguments would make the LLM decoration. So the split is:
the tool reports, the agent decides. `profile_data()` returns ~1 kB of statistics; the agent
reads it and chooses the cap and the columns to drop; `clean_data()` executes that choice.
The decision and its stated reasoning are the gradeable artefact.

---

## 8. Validating the model's arguments

**Decision.** `clean_data` rejects out-of-range caps and non-existent column names, and
returns the valid options in the error.

**Why.** An LLM choosing function arguments is an untrusted input source, and this was not
theoretical — qwen2.5:3b passed `cap_per_class=1000` (20× too small) and invented column
names like `'id'` and `'timestamp'` that silently matched nothing. Validation at that
boundary is the same discipline as validating user input at an API edge.

**The payoff.** With validation in place, qwen2.5:7b hit the guardrail, read the error, and
corrected itself on the retry. That self-correction loop is visible in the run log and is
better evidence of agentic behaviour than a first-try success would have been.

---

## 9. Identifiers survive cleaning

**Decision.** `clean_data` force-keeps `Src IP`, `Dst IP`, `Timestamp` etc. in the output
file even when the agent asks to drop them.

**Why.** Two consumers want different things from one dataset. Training must not see
identifiers (decision 4); the Correlator cannot function without them — correlation *is*
"same source, same target, same time window". Rather than maintaining two cleaned files or
hoping the agent reasons this out correctly every run, the constraint is enforced in code
and reported back as `kept_for_correlation_not_training`.

---

## 10. The Detector reuses the part-1 model

**Decision.** `detect_threats` loads `ml/model.joblib` rather than asking the LLM to spot
anomalies.

**Why.** The brief explicitly allows it ("you might already have one from before!"), and a
7B model eyeballing flow statistics would be strictly worse than a classifier trained on
550,000 labelled examples. It also ties the two halves of the project into one pipeline
instead of two disconnected exercises.

**How we know it works.** The tool returns `agreement_with_dataset_labels` — the share of
flows where the model's prediction matches ground truth — which was **0.9964** on the final
run. The joblib bundle stores the feature list alongside the model, so the cleaned flows are
reindexed onto exactly the columns the model was trained on; column order or a missing
column cannot silently corrupt inference.

---

## 11. Local models for development, not the cloud

**Decision.** Ollama with `qwen2.5:7b`, not the Gemini free tier.

**Why.** Free-tier daily request limits are reported as low as 20 requests per day. One full
five-agent crew run is 15–30 LLM calls. That is one run per day — unusable for development,
where a single prompt fix needs another run to verify. Local inference is slower per call
but unlimited, private (the capture never leaves the machine), and reproducible.

`CREW_MODEL` is an environment variable, so switching to Gemini for a final demo is a
one-line change, not a rewrite.

**Why 7B over 3B.** Measured, not assumed. Both were run on the same tasks; 3B invented
column names and never recovered, 7B self-corrected. The cost is wall-clock time.

---

## 12. Two failures that only appear with local models

Both are documented because they will recur for anyone reproducing this.

**`EmptyLLMResponseError`.** Ollama defaults to a small context window. The Corresponder
inherits two prior task outputs, overflows it, and the provider returns nothing. Fixed by
building a variant with `PARAMETER num_ctx 16384`, and by trimming each task's `context` to
what it actually needs rather than everything upstream.

**An infinite retry loop.** LiteLLM's request timeout defaults to 600 seconds. Generating a
long report on CPU exceeds that; the call fails, the agent retries, and it never terminates.
Fixed with `timeout=3600`, and by capping the requested report length. The second fix
matters as much as the first — the cheapest way to survive a timeout is to not generate for
that long.

---

## Honest limitations

| Limitation | Impact | Would fix by |
|---|---|---|
| Random train/test split | Flows from one attack session land in both halves; 99.8% is optimistic | Split on time, train on earlier sessions, test on later |
| 1970 timestamps | Capture device clock was unset; windows are valid within a session, not across | Normalise per session before correlating |
| Tools verified on the 552k slice | Full-capture run is unexercised end to end | One full run against `data.csv` |
| Corresponder mislabels a card | One card reads "Mirai" while its subtypes are all Bruteforce | A larger model; the tool output underneath is correct |

The last one is worth stating plainly: the prose layer is the weakest part of the system,
and it is the part a local 7B model is least good at. The numbers in the report are correct
because they come from tools; the sentences around them are only as good as the model
writing them. The brief anticipates this — "a local model won't create miracles" — and the
architecture reflects it by keeping every number out of the model's hands.
