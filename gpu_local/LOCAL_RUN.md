# Local Run Log — ML-CREW, 2026-12-11

A record of one complete, from-scratch reproduction of the project on a fresh machine:
clone → environment → part 1 (ML) → part 2 (five-agent crew). It complements
`README.md` (how the system works) and `DECISIONS.md` (why it is built that way) with
**what actually happened when it ran**, including where the agents fell short.

All numbers below are copied from the run's console output and tool results, not
estimated. The raw outputs are kept next to this file in `gpu_local/`:

| File | Contents |
|---|---|
| `01_sample.log` | Full output of `ml/01_sample.py`: class counts over all 8.66M rows and the sample histogram |
| `02_train.log` | Full output of `ml/02_train.py`: label crosstab, dedupe count, metrics, confusion matrix, top features |
| `ml_report.txt` | The `ml/report.txt` this machine produced, byte-identical to the committed one |
| `crew_run.log` | Complete console log of the five-agent crew run, with colour codes stripped |
| `incident_report.md` | The incident report written by the Corresponder in this run (§5) |

Large regenerable artefacts (`ml/model.joblib`, `ml/sample.parquet`, `crew/clean.parquet`)
are not copied here. Re-running the two `ml/` scripts reproduces them exactly.

---

## 1. Headline results

| What | Result | Matches README? |
|---|---|---|
| Part 1 accuracy (5-class attack family) | **99.82%** | Yes — `ml/report.txt` is byte-identical to the committed one |
| Part 1 balanced accuracy | **99.46%** | Yes |
| Binary benign/dangerous accuracy | 99.99% | — |
| Detector agreement with dataset labels | **99.64%** | Yes (README: 0.9964) |
| Full five-agent crew run | **1 min 50 s** on GPU | README: ~1 hour on CPU |
| Incident report produced | Yes, 4 incident cards | Not saved to file this run (see §5) |

The pipeline is fully reproducible: same seed, same sample (552,799 rows), same model,
same score. Part 1 was run twice on this machine and produced the identical report both
times.

---

## 2. Environment

| Component | Used here |
|---|---|
| OS | NixOS (Linux), no system Python |
| CPU / RAM | 16 cores / 31 GB |
| GPU | NVIDIA RTX 3070 Ti, 8 GB |
| Python | 3.12, isolated virtual environment |
| Key libraries | crewai 1.15.51, scikit-learn 1.10.0, pandas 3.1.2 |
| LLM runtime | Ollama 0.32.13 (Vulkan backend), model loaded 100% on GPU |
| LLM | `qwen2.5:7b` with a 16k-context variant (`qwen2.5:7b-16k`), as the README recommends |

Two setup notes worth knowing:

- On NixOS, pip-installed wheels (numpy etc.) need `libstdc++` exposed through a
  `shell.nix`; otherwise `import numpy` fails.
- The 16k context variant was used from the start, so the `EmptyLLMResponseError`
  described in DECISIONS §12 never appeared.

---

## 3. Part 1 — classic ML pipeline

| Step | Time | Output |
|---|---|---|
| `01_sample.py` (two streaming passes over 5.0 GB, 8.66M rows) | 17 s | `ml/sample.parquet`, 552,799 rows, all 32 subtypes present |
| `02_train.py` (RandomForest, 200 trees, all cores) | 13 s | `ml/model.joblib`, `ml/report.txt` |

Per-class results on the 30% test split (162,687 rows):

| Class | Precision | Recall | Test rows |
|---|---|---|---|
| Benign | 0.9768 | 0.9793 | 387 |
| Bruteforce | 0.9987 | 0.9988 | 10,335 |
| DoS | 0.9995 | 0.9982 | 118,199 |
| Information Gathering | 1.0000 | 0.9994 | 12,003 |
| Mirai | 0.9900 | 0.9972 | 21,763 |

After de-duplication, **542,287 rows and 73 features** remained (`02_train.log`).
Note that README and DECISIONS §4 say 74 features; the run prints 73. The report is
byte-identical to the committed one, so the docs are off by one, not the code.

The biggest single confusion: 207 DoS flows predicted as Mirai, which makes sense
because Mirai's payload *is* a DoS flood. Top feature: `Dst Port` (0.121), as
documented in DECISIONS §4.

The rarest classes survived sampling intact: DoS ICMP (9 rows), DoS MAC (30),
Background (32), Mirai DDoS GREETH (43).

---

## 4. Part 2 — the crew, agent by agent

Input: `ml/dev_raw.csv` (the 552,799-row sample written back out as CSV).

### 4.1 IDS Data Cleaner — guardrail triggered, self-corrected

1. Called `profile_data()`. It received the class balance, 5 constant columns and 5
   identifier columns.
2. **First attempt:** `clean_data(cap_per_class=100, …)`. The tool rejected it:
   `{"error": "cap_per_class must be between 2000 and 100000", "you_passed": 100}`.
3. **Second attempt:** `cap_per_class=10000`, dropping the 5 constant columns and
   requesting the 5 identifiers to be dropped. Accepted.

Result: **174,733 rows**, 1,136 duplicates removed, 81 columns kept. The identifiers
were kept by the tool (`kept_for_correlation_not_training`), as DECISIONS §9 intends.

> This is the self-correction loop from DECISIONS §8, reproduced live. This run's model
> went even further off (100 instead of the 1,000 seen in development) and still
> recovered from the error message alone.

**Shortfall:** the task asked for roughly 200k–600k rows; 174,733 is below that, and
the agent's justification does not notice. The validated range stopped an absurd value
but not a merely suboptimal one.

### 4.2 Event Correlator

Called `correlate_events(window_minutes=5, top_n=15)`. It found 550 (source, target,
window) groups and read the top 15.

The two patterns separate cleanly on the numbers, exactly as the scoring formula
intends:

| Pattern | Example group | Flows | Distinct dst ports |
|---|---|---|---|
| Port scan | 192.168.1.70 → .90, Information Gathering | 5,836 | 5,620 |
| Flood | 192.168.1.70 → .90, DoS ACK/CWR/FIN/PSH/SYN | 10,541 | **1** |

The agent named 14 attack chains: the scan, the DoS floods on a single port, and the
Mirai botnet traffic between .244/.177/.59.

**Shortfalls:**
- It listed 14 of the 15 groups.
- It labelled some Mirai groups with ~4,000 distinct ports as "floods", although by its
  own rubric that many ports suggests scanning.
- It merged two separate time windows into one chain.

### 4.3 Threat Detector — reuses the part-1 model

Called `detect_threats(top_n=10)`:

- **174,733** flows scored, **173,410** flagged as attacks
- **99.64%** agreement with the dataset's own labels
- Top threats: one DoS campaign (96,979 flows, conf. 0.998), Bruteforce (21,980 flows,
  0.999), Information Gathering (9,934 flows across 9,206 ports, 0.999), and six Mirai
  groups (0.988–1.0).

**Shortfall:** the task explicitly told the agent to flag detections whose labelled
subtypes disagree with the predicted family. Two groups do disagree: the "DoS" groups
for .70→.90 and .90→.70 also contain Bruteforce FTP/SSH/Telnet flows. The tool exposed
this in `labelled_subtypes`, but the agent did not flag it.

### 4.4 Detection Explainer

Did not use a tool. It wrote two or three plain-language sentences per attack family
for a non-specialist defender, and these were carried into the final report.

### 4.5 Incident Corresponder

Produced the incident report below as its final answer, **but did not call
`write_incident_report`**, so `crew/incident_report.md` was not updated. The text was
recovered from the run log and saved as `gpu_local/incident_report.md`.

---

## 5. The incident report this run produced (verbatim)

```markdown
# Incident Report
## Summary
Based on the analysis of the cleaned flows using the trained RandomForest
model, the following key findings were identified:
- **Total Flows Scored:** 174,733
- **Flows Flagged as Attack:** 173,410
- **Model Agreement with Dataset Labels:** 99.64%
The detected threats include DoS attacks, bruteforce attacks, Mirai DDoS
attacks, and information gathering activities. The high confidence levels
in the model's detections indicate a reliable threat detection mechanism.

## Incident Cards
### DoS Attack
- **WHO:** 192.168.1.70
- **WHOM:** 192.168.1.90
- **WHEN:** 1970-01-01 04:08:55 to 1970-01-03 06:19:04
- **WHAT Method:** DoS ACK, DoS CWR
- **Evidence:** 96,979 flows detected, 4 distinct destination ports, mean
  confidence score of 0.998
- **Explanation:** This attack aims to overwhelm the target system with a
  flood of traffic, making it unavailable to legitimate users. The high
  confidence score of 0.998 strongly indicates a genuine DoS attack.

### Bruteforce Attack
- **WHO:** 192.168.1.70
- **WHOM:** 192.168.1.90
- **WHEN:** 1970-01-01 07:58:35 to 1970-01-02 10:40:33
- **WHAT Method:** Bruteforce DNS, Bruteforce FTP, Bruteforce HTTP,
  Bruteforce SSH
- **Evidence:** 21,980 flows detected, 5 distinct destination ports, mean
  confidence score of 0.999
- **Explanation:** This attack involves repeatedly trying different
  passwords or passphrases to gain unauthorized access to a system. The high
  confidence score of 0.999 suggests this is a real threat, likely targeting
  common services like DNS, FTP, HTTP, and SSH.

### Mirai DDoS Attack
- **WHO:** 192.168.1.244, 192.168.1.177, 192.168.1.59
- **WHOM:** 192.168.1.59, 192.168.1.42, 192.168.1.244
- **WHEN:** 2023-02-07 15:43:33 to 2023-02-08 04:17:06
- **WHAT Method:** Mirai DDoS ACK, Mirai DDoS GREETH, Mirai DDoS GREIP,
  Mirai DDoS HTTP
- **Evidence:** Multiple instances detected, high confidence scores
  ranging from 0.988 to 1.0, large number of distinct destination ports (up
  to 5,730)
- **Explanation:** This attack uses a botnet of infected devices to flood
  a target with traffic, causing it to crash or slow down. The high
  confidence scores and the large number of distinct ports indicate a
  significant threat from a Mirai botnet.

### Information Gathering
- **WHO:** 192.168.1.70
- **WHOM:** 192.168.1.90
- **WHEN:** 1970-01-01 05:07:29 to 1970-01-01 09:19:10
- **WHAT Method:** Information Gathering
- **Evidence:** 9,934 flows detected, 9,206 distinct destination ports,
  mean confidence score of 0.999
- **Explanation:** This attack involves collecting information about the
  target system to identify vulnerabilities. The high confidence score of
  0.999 suggests this is a real threat, likely aimed at gathering
  information about the network.
```

### Compared with the report committed in the repo

| | Committed report (earlier run) | This run |
|---|---|---|
| Flows scored | 97,703 | 174,733 (the agent chose a different cap) |
| Bruteforce card | Mislabelled as "Mirai-Based Attack" | **Correctly labelled "Bruteforce Attack"** |
| Cards | 6 (three "Mirai-Based Attack", one of them the mislabelled Bruteforce) | 4: one per attack family, with the Mirai hosts merged into a single card |
| Saved to file | Yes | No: the tool call was skipped |

The README's known limitation ("the Corresponder sometimes mislabels a card") did not
occur this time, but a different failure did. Both runs used the same code and the same
model. The variation comes entirely from the LLM's choices.

---

## 6. What this run demonstrates

1. **Reproducibility of part 1.** On different hardware and a different OS, the
   result is identical to the byte: same sample, same model, same 99.82%.
2. **Tools keep the numbers honest.** Every figure in the incident report (flow counts,
   ports, confidences, 99.64%) traces back to a tool's JSON output. Where the agents
   erred, it was in *interpretation and prose*, never in the numbers. That is the
   architecture of DECISIONS §7 working as designed.
3. **Guardrails work, but only on what they check.** The cap validation caught `100`
   and forced a correction. It could not catch `10000` landing below the 200k-row goal,
   because that goal lives only in the prompt, not in code.
4. **A 7B local model follows the shape of a task more reliably than its details.** All
   five agents completed and produced well-structured output. They skipped the finer
   instructions: flag disagreeing labels, call the save tool, apply the scan-vs-flood
   rubric consistently.
5. **The GPU changes the development loop.** A full crew run took under two minutes
   instead of about an hour, so prompt iterations become cheap enough to run many
   times.

### Possible fixes suggested by this run

- Enforce the row-count target in `clean_data` (e.g. return a warning when the result
  falls outside 200k–600k), so the agent receives the same kind of feedback that fixed
  the cap.
- Write the Corresponder's final output to `crew/incident_report.md` from `crew.py`
  after `kickoff()`, instead of relying on the agent to call the tool.
- Compute the label/prediction disagreement inside `detect_threats` and return it as an
  explicit `disagreements` field, rather than asking the model to spot it.

The three fixes share one idea: anything that must happen every time belongs in code,
not in a prompt.
