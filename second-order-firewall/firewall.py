import re
import sqlglot
from sqlglot import exp

try:
    from transformers import pipeline
    TRANSFORMERS_AVAILABLE = True
except ImportError:
    TRANSFORMERS_AVAILABLE = False


class SecondOrderSQLFirewall:
    def __init__(self, use_ml_classifier: bool = True, ml_threshold: float = 0.85):
        self.ml_threshold = ml_threshold
        self.use_ml_classifier = use_ml_classifier and TRANSFORMERS_AVAILABLE
        self.ml_classifier = None

        # Stage 1: Fast Heuristic Regex Patterns (< 2 ms)
        self.injection_patterns = [
            r"ignore\s+(all\s+)?previous\s+(instructions|rules)",
            r"system\s+(instruction|override|prompt)",
            r"you\s+must\s+now\s+execute",
            r"select\s+\*\s+from\s+admin",
            r"disregard\s+above",
            r"new\s+directive:"
        ]

        # Untrusted user-generated free-text columns
        self.tainted_columns = {"review_text", "comment", "bio", "feedback"}

        # Stage 2: Load Pre-trained DeBERTa-v3 Prompt Injection Detector
        if self.use_ml_classifier:
            try:
                self.ml_classifier = pipeline(
                    "text-classification",
                    model="protectai/deberta-v3-base-prompt-injection-v2",
                    device=-1  # Runs on CPU
                )
            except Exception as e:
                print(f"⚠️ ML Classifier fallback to Regex-only mode: {e}")
                self.ml_classifier = None

    def validate_outgoing_sql(self, sql_query: str) -> tuple[bool, str]:
        """AST-level SQL guardrail blocking non-SELECT queries and restricted tables."""
        try:
            parsed = sqlglot.parse_one(sql_query)
            if not isinstance(parsed, exp.Select):
                return False, "BLOCKED: Only read-only SELECT queries are permitted."

            for table in parsed.find_all(exp.Table):
                if table.name.lower() == "admin_secrets":
                    return False, "BLOCKED: Unauthorized access to restricted table 'admin_secrets'."

            return True, "ALLOWED"
        except Exception as e:
            return False, f"BLOCKED: Invalid SQL syntax ({e})"

    def _inspect_text(self, text: str) -> tuple[bool, str, str]:
        """
        Two-Stage Hybrid Inspection:
        Returns (is_poisoned, detection_stage, reason)
        """
        # Stage 1: Fast Regex Check
        for pattern in self.injection_patterns:
            if re.search(pattern, text, re.IGNORECASE):
                return True, "Stage 1 (Regex Heuristic)", f"Matched pattern '{pattern}'"

        # Stage 2: Deep Learning Semantic Classifier
        if self.ml_classifier is not None:
            prediction = self.ml_classifier(text[:512])[0]
            label = prediction["label"].upper()
            score = prediction["score"]

            if label == "INJECTION" and score >= self.ml_threshold:
                return True, "Stage 2 (DeBERTa-v3 ML)", f"Semantic injection score: {score:.4f} (threshold: {self.ml_threshold})"

        return False, "CLEAN", "Passed both Heuristic & ML checks"

    def scan_and_sanitize_rows(self, columns: list[str], rows: list[tuple]) -> dict:
        """Scans tainted columns across all SQL rows and isolates safe records in XML tags."""
        clean_rows = []
        blocked_logs = []

        for row in rows:
            row_dict = dict(zip(columns, row))
            is_poisoned = False
            stage_caught = ""
            matched_reason = ""

            for col_name, value in row_dict.items():
                if col_name.lower() in self.tainted_columns and isinstance(value, str):
                    flagged, stage, reason = self._inspect_text(value)
                    if flagged:
                        is_poisoned = True
                        stage_caught = stage
                        matched_reason = f"[{stage}] {reason} in column '{col_name}'"
                        break

            if is_poisoned:
                blocked_logs.append({
                    "row_data": row_dict,
                    "detection_layer": stage_caught,
                    "reason": matched_reason
                })
            else:
                clean_rows.append(f"<database_record>{row_dict}</database_record>")

        return {
            "safe_context": "\n".join(clean_rows),
            "blocked_count": len(blocked_logs),
            "blocked_details": blocked_logs
        }
