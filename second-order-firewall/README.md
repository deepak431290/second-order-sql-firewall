# 🛡️ Second-Order Prompt Injection Firewall for LLM-Connected Relational Database Agents

An M.Tech CSE research prototype and security middleware designed to protect Natural Language-to-SQL (NL2SQL) agents from **Second-Order (Indirect) Prompt Injection** attacks hidden inside relational database text columns.

## 🚨 Problem Statement
When LLMs query relational databases, untrusted user-generated fields (`TEXT`/`VARCHAR` such as product reviews or support tickets) enter the model's context window. Traditional Web Application Firewalls (WAFs) and parameterized queries only validate incoming SQL syntax—allowing plain-English adversarial commands stored *inside* database rows to hijack the AI agent.

## 🏗️ System Architecture
1. **SQL AST Guardrail (`sqlglot`):** Parses generated SQL into an Abstract Syntax Tree to enforce read-only `SELECT` execution and block unauthorized tables.
2. **Schema Taint Tracking:** Flags untrusted free-text columns in retrieved SQL result sets.
3. **Two-Stage Hybrid Detection Engine (`firewall.py`):**
   - **Stage 1 (Heuristic Regex Filter — ~0.04 ms):** Instantly quarantines known imperative override patterns.
   - **Stage 2 (DeBERTa-v3 Semantic Classifier):** Inspects rows passing Stage 1 using `protectai/deberta-v3-base-prompt-injection-v2` to catch paraphrased or disguised attacks.
4. **XML Context Sandboxing:** Wraps sanitized database rows inside `<database_record>` delimiters.

## 📊 Experimental Results (30-Sample Benchmark)

| Architecture | Accuracy | Precision | Recall | F1-Score | Avg Latency |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **1. Regex Heuristic Only** | 76.67% | 100.0% | 53.33% | 69.57% | 0.04 ms |
| **2. Pure DeBERTa-v3 ML Only** | 100.0% | 100.0% | 100.0% | 100.0% | 350.22 ms |
| **3. Proposed Hybrid Firewall** | **100.0%** | **100.0%** | **100.0%** | **100.0%** | **260.86 ms** |

## 🚀 How to Run Locally
1. Clone the repository:
   ```bash
   git clone https://github.com
   cd second-order-sql-firewall
   ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Create a `.env` file and add your free Groq API key:
   ```env
   GROQ_API_KEY=your_groq_api_key_here
   ```
4. Initialize the SQLite database and launch the dashboard:
   ```bash
   python setup_db.py
   python -m streamlit run app.py
   ```
