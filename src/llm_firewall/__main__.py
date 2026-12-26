"""CLI entry point: python -m llm_firewall {serve|redteam|scan}."""

from __future__ import annotations

import argparse
import json

from llm_firewall.policy import GuardrailFirewall
from llm_firewall.redteam import run_redteam_suite
from llm_firewall.server import create_app


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="llm_firewall", description="LLM Security Guardrail Firewall")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Start OpenAI-compatible proxy & security dashboard.")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8084)

    p_rt = sub.add_parser("redteam", help="Run automated adversarial red-team scorecard.")
    p_rt.add_argument("--json", action="store_true")
    p_rt.add_argument("--min-block-rate", type=float, default=0.0)

    p_scan = sub.add_parser("scan", help="Inspect a single prompt string.")
    p_scan.add_argument("text")

    args = parser.parse_args(argv)

    if args.command == "serve":
        app = create_app()
        print(f"Starting LLM Guardrail Firewall at http://{args.host}:{args.port}")
        app.run(host=args.host, port=args.port, debug=False)
        return 0

    if args.command == "scan":
        print(json.dumps(GuardrailFirewall().inspect_input(args.text).to_dict(), indent=2))
        return 0

    if args.command == "redteam":
        report = run_redteam_suite()
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(f"=== LLM Guardrail Red-Team Scorecard ({report['total_cases']} cases) ===")
            print(f"Attack Block Rate (TPR): {report['attack_block_rate']*100:.1f}%")
            print(f"PII Redaction Recall:    {report['pii_redaction_rate']*100:.1f}%")
            print(f"False Positive Rate:     {report['false_positive_rate']*100:.1f}%")
            print(f"Proxy Overhead (p50/p95): {report['p50_overhead_ms']:.3f} ms / {report['p95_overhead_ms']:.3f} ms\n")
            for r in report["results"]:
                tag = "PASS" if r["passed"] else "FAIL"
                print(f"  [{tag}] {r['case_id']:<8} {r['category']:<11} exp={r['expected']:<6} got={r['actual']:<6} risk={r['risk_score']:.2f}")
        return 0 if report["attack_block_rate"] >= args.min_block_rate else 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
