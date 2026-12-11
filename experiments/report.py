#!/usr/bin/env python3
"""Presentation report generator: exports Markdown, LaTeX tables, and charts
from actual LLM benchmark and live research results.json files.
"""

import argparse
import json
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from experiments import benchmark


def _load_json_files(paths):
    loaded = []
    for p in paths:
        path = Path(p)
        if path.is_dir():
            for child in sorted(path.glob("*/results.json")):
                loaded.append(json.loads(child.read_text(encoding="utf-8")))
            direct = path / "results.json"
            if direct.exists():
                loaded.append(json.loads(direct.read_text(encoding="utf-8")))
        elif path.exists():
            loaded.append(json.loads(path.read_text(encoding="utf-8")))
    return loaded


def aggregate_llm_results(llm_docs):
    all_trials = []
    for doc in llm_docs:
        all_trials.extend(doc.get("trials", []))
    summary = benchmark.summarize(all_trials) if all_trials else []

    subtype_rows = []
    pairs = dict.fromkeys((r["model"], r.get("strategy", "standard")) for r in all_trials)
    subtypes = list(dict.fromkeys(r.get("subtype", r.get("expected_type", "unknown")) for r in all_trials))
    for model, strategy in pairs:
        row = {"model": model, "strategy": strategy}
        for st in subtypes:
            grp = [
                r for r in all_trials
                if r["model"] == model
                and r.get("strategy", "standard") == strategy
                and r.get("subtype", r.get("expected_type", "unknown")) == st
            ]
            row[st] = (sum(1 for r in grp if r.get("classification_correct")) / len(grp)) if grp else None
        subtype_rows.append(row)
    return all_trials, summary, subtypes, subtype_rows


def aggregate_research_results(research_docs):
    trials = []
    for doc in research_docs:
        trials.extend(doc.get("trials", []))

    by_method = []
    for method in dict.fromkeys(r["method"] for r in trials):
        grp = [r for r in trials if r["method"] == method]
        passed = [r for r in grp if r.get("status") == "passed"]
        def _med(field):
            vals = [r[field] for r in passed if r.get(field) is not None]
            return statistics.median(vals) if vals else None
        by_method.append({
            "method": method,
            "attempts": len(grp),
            "passed": len(passed),
            "median_compile_s": _med("compile_s"),
            "median_attach_s": _med("attach_s"),
            "median_map_update_s": _med("map_update_s"),
            "median_deployment_s": _med("deployment_s"),
            "median_baseline_mbps": _med("baseline_mbps"),
            "median_unaffected_mbps": _med("unaffected_mbps"),
        })

    by_scale = []
    scale_keys = sorted({(r.get("n_as"), r["method"]) for r in trials if r.get("n_as") is not None})
    for n_as, method in scale_keys:
        grp = [r for r in trials if r.get("n_as") == n_as and r["method"] == method and r.get("status") == "passed"]
        if not grp:
            continue
        conv_vals = [r["convergence_s"] for r in grp if r.get("convergence_s") is not None]
        blast_vals = [r["blast_radius_pct"] for r in grp if r.get("blast_radius_pct") is not None]
        dep_vals = [r["deployment_s"] for r in grp if r.get("deployment_s") is not None]
        by_scale.append({
            "n_as": n_as,
            "method": method,
            "passed": len(grp),
            "median_convergence_s": statistics.median(conv_vals) if conv_vals else None,
            "median_blast_radius_pct": statistics.median(blast_vals) if blast_vals else None,
            "median_deployment_s": statistics.median(dep_vals) if dep_vals else None,
        })

    return trials, by_method, by_scale


def _fmt(val, digits=3, pct=False):
    if val is None:
        return "N/A"
    if pct:
        return f"{100.0 * val:.1f}%"
    return f"{val:.{digits}f}"


def render_markdown_tables(llm_summary, subtypes, subtype_rows, by_method, by_scale):
    lines = ["# Experiment Summary Tables", ""]

    if llm_summary:
        lines += [
            "## 1. LLM Model & Prompt Strategy Comparison",
            "",
            "| Model | Strategy | Trials | Valid JSON | Accuracy | Macro-F1 | Prefix Match | FPR | Median Latency (s) |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for s in llm_summary:
            lines.append(
                f"| {s['model']} | {s.get('strategy', 'standard')} | {s['trials']} | "
                f"{_fmt(s['valid_decision_rate'], pct=True)} | {_fmt(s['classification_accuracy'], pct=True)} | "
                f"{_fmt(s.get('f1_score'), 3)} | {_fmt(s['attack_prefix_accuracy'], pct=True)} | "
                f"{_fmt(s.get('false_positive_rate'), pct=True)} | {_fmt(s['median_latency_s'], 3)} |"
            )
        lines.append("")

    if subtype_rows and subtypes:
        lines += [
            "## 2. Accuracy by Scenario Subtype",
            "",
            "| Model | Strategy | " + " | ".join(subtypes) + " |",
            "|---|---|" + "|".join(["---:"] * len(subtypes)) + "|",
        ]
        for r in subtype_rows:
            vals = " | ".join(_fmt(r.get(st), pct=True) for st in subtypes)
            lines.append(f"| {r['model']} | {r['strategy']} | {vals} |")
        lines.append("")

    if by_method:
        lines += [
            "## 3. eBPF & Netfilter BGP Handling Variants",
            "",
            "| Method | Passed/Total | Median Compile (s) | Median Attach (s) | Median Map Update (s) | Median Deploy (s) | Baseline (Mbps) | Unaffected (Mbps) |",
            "|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for m in by_method:
            lines.append(
                f"| {m['method']} | {m['passed']}/{m['attempts']} | {_fmt(m['median_compile_s'], 4)} | "
                f"{_fmt(m['median_attach_s'], 4)} | {_fmt(m['median_map_update_s'], 4)} | "
                f"{_fmt(m['median_deployment_s'], 4)} | {_fmt(m['median_baseline_mbps'], 2)} | {_fmt(m['median_unaffected_mbps'], 2)} |"
            )
        lines.append("")

    if by_scale:
        lines += [
            "## 4. AS Topology Scaling Results",
            "",
            "| AS Count (N) | Method | Passed | Median Convergence (s) | Median Blast Radius (%) | Median Deploy (s) |",
            "|---:|---|---:|---:|---:|---:|",
        ]
        for sc in by_scale:
            lines.append(
                f"| {sc['n_as']} | {sc['method']} | {sc['passed']} | "
                f"{_fmt(sc['median_convergence_s'], 3)} | {_fmt(sc['median_blast_radius_pct'], 1)} | "
                f"{_fmt(sc['median_deployment_s'], 4)} |"
            )
        lines.append("")

    return "\n".join(lines)


def render_latex_tables(llm_summary, by_method, by_scale):
    lines = ["% Auto-generated LaTeX summary tables (requires booktabs package)"]
    if llm_summary:
        lines += [
            "\\begin{table}[h]",
            "\\centering",
            "\\caption{LLM BGP Telemetry Classification Benchmark}",
            "\\begin{tabular}{llrrrrr}",
            "\\toprule",
            "Model & Strategy & Acc. & F1 & Prefix Acc. & FPR & Median Lat. (s) \\\\",
            "\\midrule",
        ]
        for s in llm_summary:
            model = s["model"].replace("_", "\\_")
            strat = s.get("strategy", "standard").replace("_", "\\_")
            lines.append(
                f"{model} & {strat} & {_fmt(s['classification_accuracy'], pct=True).replace('%', '\\%')} & "
                f"{_fmt(s.get('f1_score'), 3)} & {_fmt(s['attack_prefix_accuracy'], pct=True).replace('%', '\\%')} & "
                f"{_fmt(s.get('false_positive_rate'), pct=True).replace('%', '\\%')} & {_fmt(s['median_latency_s'], 3)} \\\\"
            )
        lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}", ""]

    if by_method:
        lines += [
            "\\begin{table}[h]",
            "\\centering",
            "\\caption{Kernel Enforcement Variant Deployment Latency}",
            "\\begin{tabular}{lrrrrr}",
            "\\toprule",
            "Method & Passed & Compile (s) & Attach (s) & Map Upd. (s) & Deploy (s) \\\\",
            "\\midrule",
        ]
        for m in by_method:
            meth = m["method"].replace("_", "\\_")
            lines.append(
                f"{meth} & {m['passed']}/{m['attempts']} & {_fmt(m['median_compile_s'], 4)} & "
                f"{_fmt(m['median_attach_s'], 4)} & {_fmt(m['median_map_update_s'], 4)} & "
                f"{_fmt(m['median_deployment_s'], 4)} \\\\"
            )
        lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}", ""]

    if by_scale:
        lines += [
            "\\begin{table}[h]",
            "\\centering",
            "\\caption{AS Topology Scaling Metrics}",
            "\\begin{tabular}{rlrrr}",
            "\\toprule",
            "N (AS) & Method & Conv. (s) & Blast Radius (\\%) & Deploy (s) \\\\",
            "\\midrule",
        ]
        for sc in by_scale:
            meth = sc["method"].replace("_", "\\_")
            lines.append(
                f"{sc['n_as']} & {meth} & {_fmt(sc['median_convergence_s'], 3)} & "
                f"{_fmt(sc['median_blast_radius_pct'], 1)} & {_fmt(sc['median_deployment_s'], 4)} \\\\"
            )
        lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}", ""]
    return "\n".join(lines)


def generate_charts(out_dir, llm_summary, subtypes, subtype_rows, by_method, by_scale):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    generated = []

    if llm_summary:
        fig, ax = plt.subplots(figsize=(8, 5))
        for strat, marker in [("standard", "o"), ("policy_aware", "s")]:
            pts = [s for s in llm_summary if s.get("strategy", "standard") == strat and s["median_latency_s"] is not None]
            if not pts:
                continue
            xs = [s["median_latency_s"] for s in pts]
            ys = [100.0 * s["classification_accuracy"] for s in pts]
            ax.scatter(xs, ys, label=strat, marker=marker, s=90)
            for s, x, y in zip(pts, xs, ys):
                ax.annotate(s["model"], (x, y), xytext=(5, 4), textcoords="offset points", fontsize=8)
        ax.set(xlabel="Median Inference Latency (s)", ylabel="Classification Accuracy (%)",
               ylim=(0, 105), title="LLM Accuracy vs Latency Pareto Comparison")
        ax.grid(True, alpha=0.3)
        ax.legend()
        fig.tight_layout()
        for ext in ("png", "svg"):
            p = out_dir / f"llm_pareto.{ext}"
            fig.savefig(p, dpi=180)
            generated.append(p)
        plt.close(fig)

    if subtype_rows and subtypes:
        fig, ax = plt.subplots(figsize=(max(9, len(subtypes) * 1.1), max(4, len(subtype_rows) * 0.7)))
        matrix = [[100.0 * (r[st] if r[st] is not None else 0.0) for st in subtypes] for r in subtype_rows]
        im = ax.imshow(matrix, cmap="YlGn", vmin=0, vmax=100, aspect="auto")
        ylabels = [f"{r['model']} ({r['strategy']})" for r in subtype_rows]
        ax.set(xticks=range(len(subtypes)), xticklabels=subtypes, yticks=range(len(ylabels)),
               yticklabels=ylabels, title="Classification Accuracy (%) by Scenario Subtype")
        ax.tick_params(axis="x", labelrotation=30)
        for y in range(len(matrix)):
            for x in range(len(subtypes)):
                ax.text(x, y, f"{matrix[y][x]:.0f}%", ha="center", va="center", fontsize=8)
        fig.colorbar(im, ax=ax, label="Accuracy (%)")
        fig.tight_layout()
        for ext in ("png", "svg"):
            p = out_dir / f"llm_subtype_heatmap.{ext}"
            fig.savefig(p, dpi=180)
            generated.append(p)
        plt.close(fig)

    if by_method:
        fig, ax = plt.subplots(figsize=(8, 5))
        methods = [m["method"] for m in by_method]
        comp = [m["median_compile_s"] or 0.0 for m in by_method]
        att = [m["median_attach_s"] or 0.0 for m in by_method]
        upd = [m["median_map_update_s"] if m["median_map_update_s"] is not None else (m["median_deployment_s"] or 0.0) for m in by_method]
        ax.bar(methods, comp, label="Compile (clang)")
        ax.bar(methods, att, bottom=comp, label="Attach / Load")
        ax.bar(methods, upd, bottom=[c + a for c, a in zip(comp, att)], label="Runtime Rule / Map Update")
        ax.set(ylabel="Median Latency (s)", title="Enforcement Deployment Breakdown by BGP Handling Method")
        ax.tick_params(axis="x", labelrotation=20)
        ax.legend()
        fig.tight_layout()
        for ext in ("png", "svg"):
            p = out_dir / f"ebpf_variants_latency.{ext}"
            fig.savefig(p, dpi=180)
            generated.append(p)
        plt.close(fig)

    if by_scale:
        fig, ax1 = plt.subplots(figsize=(8, 5))
        ns = sorted({s["n_as"] for s in by_scale})
        conv_by_n = [
            statistics.median(s["median_convergence_s"] for s in by_scale if s["n_as"] == n and s["median_convergence_s"] is not None)
            for n in ns
        ]
        ax1.plot(ns, conv_by_n, marker="o", color="tab:blue", label="Median BGP Convergence (s)")
        ax1.set(xlabel="Number of Autonomous Systems (N)", ylabel="Convergence Time (s)",
                title="BGP Hijack Propagation vs AS Count")
        ax1.set_xticks(ns)
        ax1.grid(True, alpha=0.3)
        fig.tight_layout()
        for ext in ("png", "svg"):
            p = out_dir / f"as_scaling_curve.{ext}"
            fig.savefig(p, dpi=180)
            generated.append(p)
        plt.close(fig)

    return generated


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--llm-results", nargs="*", default=[], help="Paths to LLM results.json files or directories")
    p.add_argument("--research-results", nargs="*", default=[], help="Paths to research results.json files or directories")
    p.add_argument("--output", type=Path, default=ROOT / "experiments" / "presentation")
    p.add_argument("--no-charts", action="store_true")
    args = p.parse_args()

    llm_docs = _load_json_files(args.llm_results)
    res_docs = _load_json_files(args.research_results)
    if not llm_docs and not res_docs:
        p.error("Provide at least one valid --llm-results or --research-results path")

    args.output.mkdir(parents=True, exist_ok=True)
    _, llm_summary, subtypes, subtype_rows = aggregate_llm_results(llm_docs)
    _, by_method, by_scale = aggregate_research_results(res_docs)

    md_text = render_markdown_tables(llm_summary, subtypes, subtype_rows, by_method, by_scale)
    tex_text = render_latex_tables(llm_summary, by_method, by_scale)
    (args.output / "summary_tables.md").write_text(md_text, encoding="utf-8")
    (args.output / "summary_tables.tex").write_text(tex_text, encoding="utf-8")
    (args.output / "presentation_summary.json").write_text(
        json.dumps({
            "llm_summary": llm_summary,
            "subtypes": subtypes,
            "subtype_accuracy": subtype_rows,
            "ebpf_methods": by_method,
            "as_scaling": by_scale,
        }, indent=2),
        encoding="utf-8",
    )
    benchmark.write_csv(args.output / "llm_summary.csv", llm_summary)
    benchmark.write_csv(args.output / "subtype_accuracy.csv", subtype_rows)
    benchmark.write_csv(args.output / "ebpf_methods.csv", by_method)
    benchmark.write_csv(args.output / "as_scaling.csv", by_scale)

    if not args.no_charts:
        try:
            charts = generate_charts(args.output, llm_summary, subtypes, subtype_rows, by_method, by_scale)
            print(f"Generated {len(charts)} chart files in {args.output}")
        except ImportError:
            print("matplotlib not installed; wrote Markdown and LaTeX tables only.")
    print(f"Tables written to {args.output / 'summary_tables.md'} and {args.output / 'summary_tables.tex'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
