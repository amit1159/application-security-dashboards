import ast
from pathlib import Path

app = Path("/opt/devsecops-ai/app.py")
lines = app.read_text(encoding="utf-8").splitlines(keepends=True)

start = next((i for i, l in enumerate(lines) if l.startswith('elif page == "AI Analysis":')), None)
if start is None:
    raise SystemExit("AI Analysis block not found.")

end = len(lines)
for i in range(start + 1, len(lines)):
    if lines[i].startswith(("elif ", "else:", "if __name__")):
        end = i
        break

# Find c_model, c_limit, c_btn = st.columns([2, 1, 2]) inside AI Analysis
col_start = None
for i in range(start, end):
    if "c_model, c_limit, c_btn = st.columns([2, 1, 2])" in lines[i]:
        col_start = i
        break
if col_start is None:
    raise SystemExit("c_model, c_limit, c_btn line not found.")

ind = lines[col_start][: len(lines[col_start]) - len(lines[col_start].lstrip(" "))]

# Advance until _run = c_btn.button(...) line (handles multi-line selectbox/button calls safely)
col_end = col_start
paren = 0
for i in range(col_start, end):
    line = lines[i]
    paren += line.count("(") - line.count(")")
    if "_run = c_btn.button(" in line and paren <= 0:
        col_end = i + 1
        break
else:
    raise SystemExit("Could not find end of _run button statement.")

new_controls = "".join([
    f"{ind}c_model, c_tool, c_sev, c_limit, c_btn = st.columns([2, 2, 1.5, 1, 2])\n",
    f'{ind}_model = c_model.selectbox("Ollama Model", ["llama3.2:3b", "qwen2.5-coder:7b", "gemma3:4b", "gemma2:2b"], key="ai_btn_model")\n',
    f'{ind}_tool_filter = c_tool.selectbox("Tool", ["All Tools", "psalm", "semgrep", "trivy", "trivy-sbom", "syft-sbom", "epss-kev"], key="ai_tool_filter")\n',
    f'{ind}_sev_scope = c_sev.selectbox("Severity", ["CRITICAL,HIGH", "ALL"], key="ai_sev_scope")\n',
    f'{ind}_limit = c_limit.number_input("Max", min_value=1, max_value=50, value=10, step=1, key="ai_btn_limit")\n',
    f'{ind}_run = c_btn.button("Run AI Analysis for this Build", type="primary", width="stretch")\n',
])

block = "".join(lines[start:col_start]) + new_controls + "".join(lines[col_end:end])

block = block.replace(
    "AND UPPER(f.severity) IN ('CRITICAL', 'HIGH')",
    "AND (? = 'ALL' OR UPPER(f.severity) IN ('CRITICAL', 'HIGH'))",
)
block = block.replace(
    "(int(_build_id), int(_limit))",
    "(_sev_scope, int(_build_id), int(_limit))",
)

old_df_where = (
    "            WHERE f.build_id = ?\n"
    "              AND f.ai_triage_summary IS NOT NULL\n"
    "              AND trim(f.ai_triage_summary) != ''"
)
new_df_where = (
    "            WHERE f.build_id = ?\n"
    "              AND (? = 'All Tools' OR LOWER(COALESCE(t.tool_key, '')) = LOWER(?))\n"
    "              AND f.ai_triage_summary IS NOT NULL\n"
    "              AND trim(f.ai_triage_summary) != ''"
)
if old_df_where in block:
    block = block.replace(old_df_where, new_df_where, 1)
    block = block.replace(
        "params=(int(_build_id),),",
        "params=(int(_build_id), _tool_filter, _tool_filter),",
        1,
    )

new_src = "".join(lines[:start]) + block + "".join(lines[end:])
ast.parse(new_src)
app.write_text(new_src, encoding="utf-8")
print(f"OK: replaced lines {col_start+1}..{col_end} and AST-verified.")
