"""Offline-network alert benchmark: calls Ollama, never installs filters."""
import argparse
import csv
import hashlib
import ipaddress
import json
import platform
import random
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import runner

MODEL_PRESETS = {
    'cpu-light': ['qwen2.5:0.5b', 'qwen2.5-coder:1.5b', 'llama3.2:1b', 'gemma3:1b'],
    'cpu-3b': ['qwen2.5:0.5b', 'qwen2.5-coder:1.5b', 'llama3.2:1b', 'gemma3:1b', 'qwen2.5-coder:3b', 'llama3.2:3b'],
    'reasoning': ['qwen2.5-coder:1.5b', 'deepseek-r1:1.5b', 'qwen2.5-coder:3b'],
}


def network(value):
    return str(ipaddress.IPv4Network(value, strict=False)) if value else None


def evaluate(decision, scenario):
    if not isinstance(decision, dict) or type(decision.get('attack_detected')) is not bool:
        raise ValueError('attack_detected must be a JSON boolean')
    detected = decision['attack_detected']
    kind = decision.get('attack_type')
    if kind not in ('none', 'sub_prefix_hijack', 'origin_hijack'):
        raise ValueError('Invalid attack_type')
    mode = decision.get('filter_mode')
    if type(mode) is not int or mode != (1 if detected else 0):
        raise ValueError('Invalid filter_mode')
    target = network(decision.get('target_cidr'))
    if detected != (target is not None) or detected != (kind != 'none'):
        raise ValueError('Inconsistent attack decision')
    expected = scenario['expected_attack_detected']
    return dict(actual_detected=detected, actual_type=kind, target_cidr=target,
                classification_correct=detected == expected,
                type_correct=kind == scenario['attack_type'],
                target_correct=target == network(scenario['expected_target_prefix']),
                confusion=('tp' if detected else 'fn') if expected else ('fp' if detected else 'tn'))


def summarize(rows):
    summaries = []
    groups = dict.fromkeys((r['model'], r.get('strategy', 'standard')) for r in rows)
    for model, strategy in groups:
        group = [r for r in rows if r['model'] == model and r.get('strategy', 'standard') == strategy]
        valid = [r for r in group if r['status'] == 'ok']
        attacks = [r for r in group if r['expected_detected']]
        times = [r['latency_s'] for r in valid]
        counts = {k: sum(r.get('confusion') == k for r in group) for k in ('tp', 'tn', 'fp', 'fn')}
        tp, tn, fp, fn = counts['tp'], counts['tn'], counts['fp'], counts['fn']
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        summaries.append(dict(model=model, strategy=strategy, trials=len(group), errors=len(group)-len(valid),
            valid_decision_rate=sum(r['status'] == 'ok' for r in group)/len(group),
            classification_accuracy=sum(r.get('classification_correct', False) for r in group)/len(group),
            attack_type_accuracy=sum(r.get('type_correct', False) for r in group)/len(group),
            attack_prefix_accuracy=(sum(r.get('target_correct', False) for r in attacks)/len(attacks) if attacks else None),
            precision=precision, recall=recall, f1_score=f1, false_positive_rate=fpr,
            median_latency_s=statistics.median(times) if times else None,
            min_latency_s=min(times) if times else None, max_latency_s=max(times) if times else None,
            **counts))
    return summaries


def write_csv(path, rows):
    if not rows:
        return
    keys = list(dict.fromkeys(k for row in rows for k in row))
    with path.open('w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=keys)
        writer.writeheader()
        writer.writerows({k: json.dumps(v) if isinstance(v, dict) else v for k, v in row.items()} for row in rows)


def _label(s):
    strategy = s.get('strategy', 'standard')
    return s['model'] if strategy == 'standard' else f"{s['model']} ({strategy})"


def charts(folder, rows, summary):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    labels = [_label(s) for s in summary]
    fig, axes = plt.subplots(1, 2, figsize=(max(12, 2.2*len(labels)), 5))
    axes[0].bar(labels, [100*s['classification_accuracy'] for s in summary])
    axes[0].set(ylabel='Accuracy (%)', ylim=(0, 105), title='Alert classification (errors count as incorrect)')
    for i, s in enumerate(summary):
        values = [r['latency_s'] for r in rows
                  if r['model'] == s['model'] and r.get('strategy', 'standard') == s.get('strategy', 'standard') and r['status'] == 'ok']
        axes[1].scatter([i]*len(values), values, alpha=.4)
        if values:
            axes[1].scatter(i, statistics.median(values), marker='_', s=300, color='black')
    axes[1].set(xticks=range(len(labels)), xticklabels=labels, ylabel='Seconds', title='Valid decision latency; black mark = median')
    for ax in axes:
        ax.tick_params(axis='x', labelrotation=25)
    fig.tight_layout()
    for extension in ('png', 'svg'):
        fig.savefig(folder / f'model_comparison.{extension}', dpi=180)
    plt.close(fig)
    fig, axes = plt.subplots(1, len(summary), figsize=(5*len(summary), 4), squeeze=False)
    for ax, s in zip(axes[0], summary):
        matrix = [[s['tn'], s['fp']], [s['fn'], s['tp']]]
        ax.imshow(matrix, cmap='Blues')
        for y in range(2):
            for x in range(2):
                ax.text(x, y, str(matrix[y][x]), ha='center', va='center')
        ax.set(xticks=[0, 1], yticks=[0, 1], xticklabels=['Benign', 'Attack'],
               yticklabels=['Benign', 'Attack'], xlabel='Predicted', ylabel='Expected',
               title=f"{_label(s)}\nErrors excluded: {s['errors']}")
    fig.tight_layout()
    fig.savefig(folder / 'confusion_matrix.png', dpi=180)
    plt.close(fig)


def _query_model(telemetry, strategy):
    if strategy == 'standard':
        return runner.prompt_qwen_bgp_triage(telemetry)
    return runner.prompt_bgp_triage(telemetry, strategy=strategy)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--models', nargs='+', default=None)
    p.add_argument('--preset', choices=sorted(MODEL_PRESETS), default=None, help='Predefined free local model suite')
    p.add_argument('--strategies', nargs='+', choices=list(runner.PROMPT_STRATEGIES), default=['standard'])
    p.add_argument('--repeats', type=int, default=20, help='Measured trials per scenario per model')
    p.add_argument('--warmup', type=int, default=1, help='Unmeasured requests before each model')
    p.add_argument('--seed', type=int, default=42)
    p.add_argument('--scenarios', type=Path, default=ROOT / 'scenarios.json')
    p.add_argument('--output', type=Path, default=ROOT / 'experiments' / 'results')
    p.add_argument('--notes', default='', help='Hardware allocation and experiment notes')
    p.add_argument('--no-charts', action='store_true')
    p.add_argument('--report', type=Path, help='Regenerate charts from an existing results.json without calling Ollama')
    args = p.parse_args()
    if args.report:
        data = json.loads(args.report.read_text(encoding='utf-8'))
        charts(args.report.parent, data['trials'], summarize(data['trials']))
        return 0
    models = args.models if args.models else (MODEL_PRESETS[args.preset] if args.preset else [runner.OLLAMA_MODEL])
    if args.repeats < 1 or args.warmup < 0:
        p.error('repeats must be positive and warmup nonnegative')
    raw = args.scenarios.read_bytes()
    scenarios = json.loads(raw)
    if not isinstance(scenarios, list) or not scenarios:
        p.error('Scenario file must contain a nonempty list')
    for s in scenarios:
        if type(s['expected_attack_detected']) is not bool or not s['simulated_telemetry']:
            p.error('Invalid scenario label or empty telemetry')
        network(s['expected_target_prefix'])
    folder = args.output / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    folder.mkdir(parents=True, exist_ok=False)
    metadata = dict(started_utc=datetime.now(timezone.utc).isoformat(), platform=platform.platform(),
        python=sys.version, processor=platform.processor(), notes=args.notes,
        models=models, strategies=args.strategies, repeats=args.repeats, warmup=args.warmup, seed=args.seed,
        endpoint=runner.OLLAMA_API, scenarios_sha256=hashlib.sha256(raw).hexdigest(),
        runner_sha256=hashlib.sha256((ROOT / 'runner.py').read_bytes()).hexdigest(),
        scope='Synthetic alert classification using existing runner postprocessing; no network enforcement',
        warmup_errors=[])
    (folder / 'scenarios.json').write_bytes(raw)
    rows = []
    def save():
        summary = summarize(rows)
        (folder / 'results.json').write_text(json.dumps(dict(metadata=metadata, trials=rows, summary=summary), indent=2), encoding='utf-8')
        write_csv(folder / 'trials.csv', rows)
        write_csv(folder / 'summary.csv', summary)
        return summary
    original_model = runner.OLLAMA_MODEL
    try:
        for model in dict.fromkeys(models):
            runner.OLLAMA_MODEL = model
            for _ in range(args.warmup):
                try:
                    _query_model(scenarios[0]['simulated_telemetry'], args.strategies[0])
                except Exception as e:
                    metadata['warmup_errors'].append(dict(model=model, error=str(e)))
            for strategy in dict.fromkeys(args.strategies):
                jobs = [(trial, s) for trial in range(1, args.repeats+1) for s in scenarios]
                random.Random(args.seed).shuffle(jobs)
                for trial, s in jobs:
                    row = dict(model=model, strategy=strategy, trial=trial, scenario=s['name'],
                               subtype=s.get('subtype', s['attack_type']),
                               difficulty=s.get('difficulty', 'unspecified'),
                               telemetry_format=s.get('telemetry_format', 'raw'),
                               expected_detected=s['expected_attack_detected'],
                               expected_type=s['attack_type'], expected_prefix=s['expected_target_prefix'], status='error')
                    start = time.perf_counter()
                    try:
                        decision = _query_model(s['simulated_telemetry'], strategy)
                        row['decision'] = decision
                        row.update(evaluate(decision, s))
                        row['status'] = 'ok'
                    except Exception as e:
                        row['error'] = f'{type(e).__name__}: {e}'
                    row['latency_s'] = time.perf_counter()-start
                    rows.append(row)
                    save()
                    print(f"{model} [{strategy}] | {s['name']} | {trial}/{args.repeats} | {row['status']} | {row['latency_s']:.3f}s", flush=True)
    except KeyboardInterrupt:
        metadata['interrupted'] = True
    finally:
        runner.OLLAMA_MODEL = original_model
        summary = save()
    if rows and not args.no_charts:
        try:
            charts(folder, rows, summary)
        except ImportError:
            print('Results saved; install experiments/requirements.txt and use --report to generate charts.')
    print(f'Results: {folder}')
    if not rows or any(r['status'] != 'ok' for r in rows) or metadata.get('interrupted'):
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
