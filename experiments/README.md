# Alert classification experiments

This additive benchmark calls the existing `runner.prompt_qwen_bgp_triage()` function. It never injects routes, compiles C, or attaches XDP. Existing runner and test commands are unchanged. Ollama must be running locally, with each requested model already pulled.

## Run

From the repository root, in your Python environment:

```bash
python -m pip install -r experiments/requirements.txt
ollama pull qwen2.5-coder:1.5b
python experiments/benchmark.py --repeats 20 --notes "Record CPU, RAM, WSL allocation, and other workloads here"
```

To compare models, pull each model first, then supply its exact Ollama tag:

```bash
python experiments/benchmark.py --models qwen2.5-coder:1.5b YOUR_OTHER_MODEL_TAG --repeats 20
```

The default is 20 measured repetitions **per scenario per model** (60 requests per model with the supplied three scenarios), plus one excluded warmup request per model. Scenarios are shuffled with a fixed seed, using the same order for each model. Models run sequentially; reverse model order in another run to investigate ordering effects. Temperature remains zero, as configured by the existing runner. Repetition measures timing variability, not dataset diversity.

Use `--scenarios path/to/scenarios.json` for another labeled dataset, `--warmup 0` to include initial model loading in measurements, or `--no-charts` to export data without matplotlib. Requests inherit the runner's 60-second timeout. A warmup failure is recorded; subsequent measurements may still include model loading. Ctrl+C preserves completed trials and exits nonzero. Request/decision errors also cause a nonzero final exit status, while keeping all results.

## Artifacts

Each run creates a unique timestamped directory in `experiments/results/`:

- `results.json`: metadata, individual decisions/errors, timings, and summaries.
- `trials.csv`: individual observations for spreadsheets.
- `summary.csv`: per-model accuracy, valid decision rate, median/min/max successful latency, and confusion counts.
- `scenarios.json`: exact dataset snapshot.
- `model_comparison.png` and `.svg`: classification accuracy and individual successful latency measurements, with medians.
- `confusion_matrix.png`: benign/attack classification counts, with excluded error counts displayed.

Charts can be regenerated without Ollama:

```bash
python experiments/benchmark.py --report experiments/results/RUN_DIRECTORY/results.json
```

Results include platform/Python details and SHA-256 hashes of the dataset and runner. Record allocated CPU/RAM and model version/digest separately in `--notes`; model tags alone do not guarantee identical model weights across machines.

## Interpretation for a presentation

1. Describe the synthetic alert dataset, model tags, hardware, repetitions, warmup, and seed.
2. Show classification accuracy and confusion counts, including errors.
3. Show attack-type accuracy and attack-prefix accuracy from `summary.csv`.
4. Show the latency scatter plot and median/range. These are end-to-end Python triage-call timings, including HTTP, JSON parsing, existing prefix correction, and benchmark validation; they are not pure model inference timings.
5. Show selected incorrect decisions from `results.json` and explain limitations.

All attempted trials are included in accuracy denominators; errors count as incorrect. Prefix accuracy uses exact normalized IPv4 network equality and only attack-labeled trials. Confusion matrices exclude invalid/error responses rather than treating them as benign predictions. Latency summaries include valid decisions only; error durations remain in the raw data. Valid decision rate is a structural validation metric, **not raw JSON validity**, since the existing runner parses and postprocesses responses before returning them.

The supplied alerts explicitly identify attacks. Results demonstrate **alert classification and prefix extraction**, not independent BGP anomaly detection, packet containment, route recovery, eBPF verification success, or throughput. No deployment timings are fabricated. Twenty repetitions do not support a robust P99 estimate, so only median/range and individual measurements are shown. Broader, independently labeled scenarios are needed before generalizing accuracy.

Next research phases are live traffic validation, enforcement placement correction, and equivalent manual/Ansible/iptables baselines described in `context.md`.

## Local verification

```bash
python -m unittest experiments.test_benchmark
```

These tests use controlled responses and do not require Ollama or change network state. Their data is not experimental evidence.
