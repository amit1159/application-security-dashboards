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

block = '''elif page == "AI Analysis":
    st.subheader("AI Analysis & Resolution (Live — DB Not Modified)")

    import json as _json
    import urllib.request as _req

    db_path = "/opt/jenkins-sqlite/dbs/dfos-security.db"
    _sel = build_by_key.get(selected_build_key, {}) if "build_by_key" in globals() else {}
    _job = selected_job if "selected_job" in globals() else _sel.get("build_name")
    _build_id = _sel.get("id") or _sel.get("build_id")
    _build_num = _sel.get("build_number")

    st.caption(f"Job: `{_job}`  |  Build: `#{_build_num}`  |  DB build_id: `{_build_id}`  |  Mode: Read-only (no DB write)")

    if _build_id is None:
        st.error("Build ID resolve nahi hua. Sidebar se build dobara select karo.")
    else:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=30)

        db_tools = [
            r[0] for r in conn.execute(
                """
                SELECT DISTINCT COALESCE(t.tool_key, 'unknown')
                FROM findings f
                LEFT JOIN tools t ON t.id = f.tool_id
                WHERE f.build_id = ?
                ORDER BY 1
                """,
                (int(_build_id),),
            ).fetchall()
        ]
        tool_options = ["All Tools"] + db_tools

        c_model, c_tool, c_sev, c_limit, c_btn = st.columns([2, 2, 1.5, 1, 2])
        _model = c_model.selectbox(
            "Ollama Model",
            ["llama3.2:3b", "qwen2.5-coder:7b", "gemma3:4b", "gemma2:2b"],
            key="ai_btn_model",
        )
        _tool_filter = c_tool.selectbox("Tool", tool_options, key="ai_tool_filter")
        _sev_scope = c_sev.selectbox("Severity", ["CRITICAL,HIGH", "ALL"], key="ai_sev_scope")
        _limit = c_limit.number_input("Max", min_value=1, max_value=50, value=10, step=1, key="ai_btn_limit")
        _run = c_btn.button("Run AI Analysis for this Build", type="primary", width="stretch")

        state_key = f"ai_live_results::{int(_build_id)}::{_tool_filter}::{_sev_scope}::{_model}"
        if "ai_live_store" not in st.session_state:
            st.session_state["ai_live_store"] = {}

        if _run:
            where_parts = ["f.build_id = ?"]
            params_pending = [int(_build_id)]
            if str(_sev_scope).upper() != "ALL":
                where_parts.append("UPPER(f.severity) IN ('CRITICAL', 'HIGH')")
            if _tool_filter != "All Tools":
                where_parts.append("LOWER(trim(COALESCE(t.tool_key, ''))) = LOWER(trim(?))")
                params_pending.append(_tool_filter)
            params_pending.append(int(_limit))

            rows = conn.execute(
                f"""
                SELECT
                    f.id,
                    f.severity,
                    COALESCE(t.tool_key, 'unknown') AS tool,
                    f.title AS vulnerability,
                    f.file_path,
                    f.line,
                    f.description
                FROM findings f
                LEFT JOIN tools t ON t.id = f.tool_id
                WHERE {" AND ".join(where_parts)}
                ORDER BY
                    CASE UPPER(f.severity) WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 ELSE 2 END,
                    CASE WHEN f.file_path LIKE '%vendor/%' OR f.file_path LIKE '%PHPExcel%' THEN 2 ELSE 0 END,
                    f.id ASC
                LIMIT ?
                """,
                tuple(params_pending),
            ).fetchall()

            if not rows:
                st.warning("Is filter ke liye SQLite mein koi finding nahi mili.")
                st.session_state["ai_live_store"][state_key] = []
            else:
                prog = st.progress(0, text=f"0/{len(rows)} scanned...")
                results = []
                for idx_i, row in enumerate(rows, start=1):
                    fid, sev, tool_key, title, fpath, line, desc = row
                    prompt = (
                        "No intro text. Output ONLY these 3 lines:\\n"
                        "Risk: <true-positive|likely-fp|vendor-noise|remove-or-exclude>\\n"
                        "Fix: <1 concrete remediation>\\n"
                        "Verify: <1 concrete check>\\n"
                        "Rule: assets/zohoapi is app code, not vendor-noise.\\n"
                        f"Finding: tool={tool_key}, severity={sev}, title={title}, file={fpath}:{line}, desc={desc}"
                    )
                    payload = _json.dumps({
                        "model": _model,
                        "prompt": prompt,
                        "stream": False,
                        "options": {"num_predict": 120, "temperature": 0.1},
                    }).encode("utf-8")
                    try:
                        req = _req.Request(
                            "http://127.0.0.1:11434/api/generate",
                            data=payload,
                            headers={"Content-Type": "application/json"},
                            method="POST",
                        )
                        with _req.urlopen(req, timeout=180) as resp:
                            ans = (_json.loads(resp.read().decode("utf-8")).get("response") or "").strip()
                    except Exception as e:
                        ans = f"ERROR: {e}"
                        st.warning(f"Finding ID {fid} fail hua: {e}")

                    results.append({
                        "id": fid,
                        "severity": sev,
                        "tool": tool_key,
                        "vulnerability": title,
                        "file_path": fpath,
                        "line": line,
                        "description": desc or "",
                        "ai_resolution": ans,
                    })
                    prog.progress(idx_i / len(rows), text=f"{idx_i}/{len(rows)} scanned (ID {fid})")

                st.session_state["ai_live_store"][state_key] = results
                st.success(f"Done! {len(results)} findings live scan hui (SQLite mein kuch save nahi kiya gaya).")

        conn.close()

        live_rows = st.session_state["ai_live_store"].get(state_key, [])
        if not live_rows:
            st.info("SQLite se findings fetch karke AI scan chalane ke liye 'Run AI Analysis for this Build' dabao.")
        else:
            ai_df = pd.DataFrame(live_rows)
            m1, m2, m3 = st.columns(3)
            m1.metric("Live Scanned", len(ai_df))
            m2.metric("Critical", int((ai_df["severity"].astype(str).str.upper() == "CRITICAL").sum()))
            m3.metric("High", int((ai_df["severity"].astype(str).str.upper() == "HIGH").sum()))

            st.dataframe(
                ai_df[["id", "severity", "tool", "vulnerability", "file_path", "line", "ai_resolution"]],
                width="stretch",
                hide_index=True,
            )

            st.download_button(
                "Download Live AI Results (JSON)",
                data=_json.dumps(live_rows, indent=2, ensure_ascii=False),
                file_name=f"ai_live_{_job}_{_build_num}_{_tool_filter}.json",
                mime="application/json",
            )

            st.markdown("### Vulnerability & AI Solution")
            for _, r in ai_df.iterrows():
                with st.expander(f"[{r['severity']}] [{r['tool']}] {r['vulnerability']} — {r['file_path']}:{r['line']}"):
                    st.markdown(f"**Tool:** `{r['tool']}`  |  **ID:** `{r['id']}`")
                    if r.get("description"):
                        st.markdown(f"**Vulnerability:** {r['description']}")
                    st.markdown("**AI Solution:**")
                    st.code(str(r["ai_resolution"]).strip(), language="text")
'''

new_src = "".join(lines[:start]) + block + "\n" + "".join(lines[end:])
ast.parse(new_src)
app.write_text(new_src, encoding="utf-8")
print("Patched AI Analysis to read-only SQLite + live session display.")
