"""Sierra Red offline eval harness package."""

from src.eval.harness import (
    score_row, score_holdout, format_report, parse_model_output,
    load_kb_cves, run_holdout, chat_completion, RowResult,
)

__all__ = [
    "score_row", "score_holdout", "format_report", "parse_model_output",
    "load_kb_cves", "run_holdout", "chat_completion", "RowResult",
]