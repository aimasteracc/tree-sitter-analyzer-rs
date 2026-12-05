//! MCP facade 分发契约(SPEC §2.2)——阶段 2 单元 2 实现。
//!
//! 对照 Python 侧来源(v3.1.2,只读参考):
//! - `mcp/facade_map.py`:`FACADE_NAMES`(8)、`SET_PROJECT_PATH_TOOL_NAME`、`REMOVED_TOOL_NAMES`(5)、
//!   `LEGACY_TOOL_MAP`(62)、`NEW_ACTION_PARITY`(21)
//! - `mcp/_tool_registry.py`:facade 注册顺序(`_FACADE_REGISTRATIONS`,search/index 接受 lifecycle_manager)
//! - `mcp/tools/facade_tool.py`:`FacadeTool.execute` 7 步分发序、参数校验/投影(F4)、
//!   符号别名(R3)、`action=help`、difflib 拼写建议、`INVALID_ARGUMENT` 错误信封
//! - `mcp/tools/facade_discovery.py`:`build_help_response`(core_profile / schema_request /
//!   schema_status / description / action_schema)
//! - `mcp/legacy_shim.py`:β 旧名转发(`dispatch_legacy`,含 `codegraph_call_graph` 的
//!   `scope="graph"` 注入与响应内 `deprecation` 块)
//! - `mcp/tools/structure_facade.py`:`read` bespoke 路由的 `_as_int` 行/列边界校验
//!
//! 黄金对照物:`fixtures/facade/facade_registry.json` 与 `facade_dispatch.json`。
//!
//! 实现边界:本单元完成名录/定义/分发序/校验/帮助/错误信封的全部纯 Rust 逻辑;
//! 需要真实源码解析或执行体的动作(`structure.analyze` / `structure.outline` /
//! `structure.read`(合法参数)/ `nav.callers` 等)以 `todo!()` 保留给单元 3
//! (python_plugin / execution engine)。bespoke 路由仅移植会在执行前触发的参数
//! 校验(`structure.read` 的 `_as_int`、`structure.signatures` 的 file_path 前置检查),
//! 等价 `ValueError` 一律经 `crate::envelope::build_agent_friendly_error` 以失败信封
//! 返回:参数校验失败时不 panic;校验通过后,尚未接入执行引擎的 pending 动作会
//! 到达 `todo!()`(panic),由单元 3 实现。
//!
//! difflib:拼写建议依赖 CPython `difflib.SequenceMatcher` / `get_close_matches`
//! 的精确移植(见 [`SequenceMatcher`] / [`get_close_matches`])。

use crate::envelope::{py_repr, py_repr_str};
use serde_json::{Map, Value, json};
use std::collections::HashMap;

// =====================================================================
// 一、静态名录(facade_map.py 逐条锁定)
// =====================================================================

/// `NEW_ACTION_PARITY` 单条对照:`(capability_key, facade, action, cli_flag)`。
///
/// 与 fixture `facade_registry.json` 的 `facade_map.NEW_ACTION_PARITY` 一一对应(21 条)。
pub type ActionParity = (&'static str, &'static str, &'static str, &'static str);

/// `legacy_to_facade` 的映射结果:`(facade_name, action)`。
///
/// action 为空串表示该 legacy 工具没有 action 级投影(整体映射到 facade 默认行为)。
pub type FacadeRoute = (&'static str, &'static str);

/// 8 个 facade 名(`FACADE_NAMES`,顺序即注册顺序 `registry_order`)。
const FACADE_NAMES: [&str; 8] = [
    "search",
    "nav",
    "structure",
    "health",
    "edit",
    "project",
    "index",
    "viz",
];

/// 唯一保留独立注册的工具名(`SET_PROJECT_PATH_TOOL_NAME`)。
const SET_PROJECT_PATH_TOOL_NAME: &str = "set_project_path";

/// 5 个已移除、不再接受调用的工具名(`REMOVED_TOOL_NAMES`;此处按 fixture 的排序形态)。
const REMOVED_TOOL_NAMES: [&str; 5] = [
    "batch_search",
    "check_tools",
    "find_and_grep",
    "list_files",
    "search_content",
];

/// `LEGACY_TOOL_MAP`(62 条,`legacy 工具名 → (facade, action)`);按 Python 源码的 facade 分组声明序。
const LEGACY_TOOL_MAP: [(&str, &str, &str); 62] = [
    // -- search --------------------------------------------------------
    ("codegraph_symbol_search", "search", "symbol"),
    // F3:query_code 是 tree-sitter .scm DSL,与 symbol(BM25 FTS)是 DISTINCT 路由,不得合并
    ("query_code", "search", "query"),
    ("codegraph_query", "search", "chain"),
    // -- nav -----------------------------------------------------------
    ("codegraph_navigate", "nav", "navigate"),
    ("codegraph_call_path", "nav", "call_path"),
    ("codegraph_xref", "nav", "xref"),
    ("codegraph_resolve", "nav", "resolve"),
    ("symbol_lineage", "nav", "lineage"),
    ("codegraph_impact", "nav", "impact"),
    ("trace_impact", "nav", "trace"),
    ("codegraph_context", "nav", "context"),
    ("codegraph_callers", "nav", "callers"), // scope=point 默认
    ("codegraph_callees", "nav", "callees"), // scope=point 默认
    ("codegraph_callee_tree", "nav", "callee_tree"),
    ("codegraph_caller_tree", "nav", "caller_tree"),
    // R4:call-graph 能力经 nav.callers 的 scope=graph 分支到达(legacy shim 注入)
    ("codegraph_call_graph", "nav", "callers"),
    // -- structure -----------------------------------------------------
    ("get_code_outline", "structure", "outline"),
    ("analyze_code_structure", "structure", "analyze"),
    ("codegraph_ast_path", "structure", "ast_path"),
    ("codegraph_sitemap", "structure", "sitemap"),
    ("codegraph_class_hierarchy", "structure", "class_tree"),
    ("codegraph_class_inspect", "structure", "class_detail"),
    ("codegraph_explore", "structure", "explore"),
    ("extract_code_section", "structure", "read"),
    // -- health --------------------------------------------------------
    ("check_project_health", "health", "project"),
    ("check_file_health", "health", "file"),
    ("check_code_scale", "health", "scale"),
    ("code_patterns", "health", "patterns"),
    ("codegraph_complexity_heatmap", "health", "heatmap"),
    ("codegraph_import_graph", "health", "imports"),
    ("codegraph_dependency_matrix", "health", "matrix"),
    ("codegraph_dead_code", "health", "dead"),
    ("detect_routes", "health", "routes"),
    ("codegraph_overview", "health", "overview"),
    ("analyze_dependencies", "health", "deps"),
    ("codegraph_test_gap", "health", "test_gap"),
    // -- edit ----------------------------------------------------------
    ("safe_to_edit", "edit", "safe"),
    ("modification_guard", "edit", "guard"),
    ("analyze_change_impact", "edit", "impact"),
    ("refactoring_suggestions", "edit", "refactor"),
    ("check_constraints", "edit", "constraints"),
    ("codegraph_pr_review", "edit", "pr"),
    ("semantic_classify", "edit", "classify"),
    ("ast_diff", "edit", "ast_diff"),
    // -- project -------------------------------------------------------
    ("get_project_overview", "project", "overview"),
    ("smart_context", "project", "smart"),
    ("advise_parser_readiness", "project", "parser"),
    ("codegraph_metrics", "project", "metrics"),
    ("list_agent_skills", "project", "skills"),
    ("get_agent_workflow", "project", "workflow"),
    ("decision_journal", "project", "journal"),
    ("doc_sync", "project", "doc_sync"),
    // RFC-0027 §L7:无路由遗留名经 project.card 复活
    ("get_project_summary", "project", "card"),
    // -- index ---------------------------------------------------------
    ("codegraph_status", "index", "status"),
    ("ast_cache", "index", "cache"),
    ("build_project_index", "index", "build"),
    ("codegraph_full_index", "index", "full"),
    ("codegraph_autoindex", "index", "auto"),
    ("codegraph_incremental_sync", "index", "sync"),
    // -- viz -----------------------------------------------------------
    ("codegraph_uml", "viz", "uml"),
    ("codegraph_visualize", "viz", "graph"),
    ("codegraph_similarity", "viz", "similarity"),
];

/// `NEW_ACTION_PARITY`(21 条,Python 源码声明序):`(capability_key, facade, action, cli_flag)`。
const NEW_ACTION_PARITY_ROWS: [ActionParity; 21] = [
    ("nav_test_map", "nav", "test_map", "--test-map"),
    ("nav_co_change", "nav", "co_change", "--co-change"),
    ("edit_verify", "edit", "verify", "--verify-plan"),
    ("edit_rename", "edit", "rename", "--rename"),
    (
        "health_unreachable",
        "health",
        "unreachable",
        "--unreachable-code",
    ),
    (
        "health_middleware",
        "health",
        "middleware",
        "--detect-middleware",
    ),
    ("structure_signatures", "structure", "signatures", "--table"),
    (
        "index_knowledge",
        "index",
        "knowledge",
        "--knowledge-graph-index",
    ),
    (
        "viz_knowledge",
        "viz",
        "knowledge",
        "--knowledge-graph-export",
    ),
    ("health_self", "health", "self", "--self-health"),
    ("edit_plan_rename", "edit", "plan_rename", "--plan-rename"),
    (
        "health_refactor_queue",
        "health",
        "refactor_queue",
        "--refactor-queue",
    ),
    (
        "edit_mutation_probe",
        "edit",
        "mutation_probe",
        "--mutation-probe",
    ),
    ("nav_pulse", "nav", "pulse", "--pulse"),
    ("nav_pulse_batch", "nav", "pulse_batch", "--pulse-batch"),
    ("index_schema", "index", "schema", "--project-schema"),
    ("search_tql_schema", "search", "tql_schema", "--tql-schema"),
    ("search_tql_execute", "search", "tql_execute", "--tql"),
    (
        "search_semantic",
        "search",
        "semantic",
        "--semantic-neighbors",
    ),
    ("search_text", "search", "text", "--text-search"),
    ("search_uql", "search", "uql", "--uql"),
];

// =====================================================================
// 二、门面静态注册表(各 facade 的 actions / bespoke / 注解 / 描述)
// =====================================================================

/// 各门面完整描述(`FacadeTool.full_description()`,v3.1.2 原文)。
const SEARCH_DESCRIPTION: &str = r#"Code-intelligence (codegraph-compatible) search facade; multi-hop graph questions (callers then tests, untested callers, impact, depth/path filters) take ONE action=uql call with completeness. Covers live text, codegraph_symbol_search (BM25), codegraph_query (tree-sitter AST), codegraph_query chain DSL, TQL, and semantic symbol retrieval. Pick a capability via `action`:
- action=text — complete literal line search over admitted live project files; no AST index or ripgrep required. Params: query, root, case_mode, word_match, include_globs, exclude_globs, limit.
- action=symbol — BM25 FTS lookup of a symbol by name (fast 'where is X defined', codegraph_symbol_search equivalent). Params: query, language, kind, limit.
- action=query — tree-sitter .scm query DSL (semantic AST match, NOT the same as symbol). Params: query_key, query_string, filter, file_path.
- action=chain — jQuery-style codegraph chain DSL: compose search / explore / callers / callees in one process. Steps are separated by '.' (NOT '|'), e.g. query="search('IndexShard').callers()" or "explore('parse').related()"; a plain string with no parentheses is treated as explore(string).related(). Params: query (required — the chain string), max_symbols, max_files, include_code, compact. Deprecated (RFC-0041) for search/callers/callees/filter/take questions: prefer action=uql, which reports completeness.
- action=select — Hyphae DSL, a CSS-selector-style graph query (RFC-0003). ONE selector replaces chains of navigate/callers/search: #name, .kind (.function/.method/.class), *, :calls(#X), :callees(#X), :not(sel), :in(path), [file=p]/[language=l]/[class=C], combinators A > B / A B. Example: '.function:calls(#IndexShard):in(server/)'. Params: selector (required), max_results, output_format.
- action=subscribe — RFC-0001 reactive push: subscribe to a Hyphae selector. Receive send_resource_updated when results change; re-read resource_uri. Returns { sub_id, resource_uri }. Params: selector (required), min_interval.
- action=unsubscribe — cancel a Hyphae subscription. Params: sub_id or selector.
- action=tql_schema — full TQL (extended Hyphae) DSL reference: temporal pseudo-classes (:hot/:stale/:hotspot), depth quantifier {n,m}, :violates, :reaches, :branch, plus all standard Hyphae pseudo-classes. Call once at session start. Params: (none).
- action=tql_execute — execute a TQL (Temporal Query Language) selector: Hyphae extended with DepthQuantifier {n,m} bounded BFS, temporal pseudo-classes, reachability, architecture violations, and branch context. Call action=tql_schema first for the grammar. Params: selector (required), max_results. Edge predicates such as :calls(#X){1,2} report completeness unknown; for callers to a depth prefer action=uql.
- action=uql — RFC-0041 unified query: one call composes a source (symbol('Name') or a TQL selector) with relations (callers(depth=N), tests(), impact(), callees()) and refinements (filter/exclude/untested/take/sort); every stage reports completeness + reason codes and the total is complete only if every stage is. Compact by default; paged via cursor. Grammar: action=help target_action=uql. Params: query (required), limit, cursor, detail (compact|full). Use it when a question needs two or more hops or a filter over a traversal — e.g. symbol('X').callers().tests(), symbol('Y').callers().filter(file='m.py').untested(), symbol('X').callers(depth=2).filter(path='src/'), symbol('X').impact() — it replaces one nav call per caller. For a single one-hop lookup, nav action=callers/callees/test_map is faster (test_map and callees make no completeness claim).
- action=semantic — find symbols semantically similar to a natural-language query via vector embeddings (requires numpy + embedding pipeline). Params: query (required), top_k, min_similarity, language, kind, use_combined_score."#;
/// nav 门面完整描述(含昂贵路由详情块)。
const NAV_DESCRIPTION: &str = r#"Code-intelligence (codegraph-compatible) navigation facade (multi-hop: search action=uql). Covers codegraph_navigate, codegraph_callers, codegraph_callees, codegraph_call_path, codegraph_xref, codegraph_impact, codegraph_context, codegraph_trace, and symbol lineage/resolve in one tool. START HERE for any 'how does X work' / trace / call-flow / understand-a-class question: call action=context FIRST (ONE call composes definition + callers + callees + code for a task), then action=callee_tree or caller_tree for the FULL traversal tree in ONE call. These replace many search/navigate/Read round-trips — do NOT loop search or per-symbol navigate; reach for the tree/context actions instead.
Pick a capability via `action`:
- action=navigate — go-to-definition / symbol navigation (codegraph_navigate equivalent). Params: symbol (required), mode (full|references|callers|callees).
- action=call_path — BFS execution path between two functions ('how does A reach B?', codegraph_call_path equivalent). Params: source_function, target_function, source_file, target_file, direction (forward|backward|bidirectional), max_depth, max_paths.
- action=xref — cross-reference lookup (who uses this symbol or file, codegraph_xref equivalent). Params: symbol, mode (symbol|file), file_path.
- action=resolve — go-to-definition + find-all-references for a symbol. Params: symbol (required), mode (resolve|references), output_format.
- action=lineage — class/function inheritance and override lineage. Params: symbol (required), output_format.
- action=impact — blast-radius / risk scoring for a function or set of functions (codegraph_impact equivalent). Risk score computed from PRODUCTION edges only; tests bucket (test_callers_count, test_callees_count) always present. Params: mode (function_impact|blast_radius|risk_score), function_name, function_names, file_path, depth, include_tests (bool, default false — when true adds test_caller_files/test_callee_files to tests bucket).
- action=trace — full impact trace from a symbol outward (codegraph_trace equivalent). Params: symbol (required), output_format.
- action=context — one-call focused context for a task/symbol: composes search + definition + callers + callees in a single capped response (codegraph_context equivalent). Params: task (required — natural-language description or symbol name), max_nodes, max_code_blocks, access_mode, snapshot_id, source_generation, output_format.
- action=callers — who calls a function (codegraph_callers equivalent).
  scope=point (default) → direct 1-hop callers (fast). Params: function_name/symbol (required), file_path, include_bodies, output_format.
  scope=graph → full call-graph traversal (callers mode). Params: function_name/symbol (required), file_path, depth, output_format.
  Best for ONE hop. If the next question is about those callers (their tests, which are untested, another hop, a path filter), ask it as one search action=uql query, e.g. "symbol('X').callers().tests()" — one call instead of one per caller, with per-stage completeness.
- action=callees — what a function calls (codegraph_callees equivalent).
  scope=point (default) → direct 1-hop callees (fast). Params: function_name/symbol (required), file_path, include_bodies, output_format.
  scope=graph → full call-graph traversal (callees mode). Params: function_name/symbol (required), file_path, depth, output_format.
- action=callee_tree — depth-limited NESTED tree of everything a function transitively calls, in ONE call (no per-node iteration). Prefer this over looping action=callees. Params: symbol (required), file_path, max_depth (default 3, cap 10), max_nodes (default 150), output_format.
- action=caller_tree — depth-limited NESTED tree of everything that transitively calls a function (blast radius), in ONE call. Params: symbol (required), file_path, max_depth, max_nodes, output_format. Makes no completeness claim; for an impact set with tests, files and completeness use search action=uql query="symbol('X').impact()".
- action=test_map — which tests exercise a function (test-file callers, by file and test function name). Use BEFORE editing to know the test surface. Returns test_files (sorted, deduplicated), test_functions in 'file::fn' format (paste directly into pytest), edge_count (raw call edges across all resolved targets), unique_function_count (post-dedup; truncated is keyed to this), truncated flag (cap=50 unique functions). Params: symbol (required), file_path, output_format. One symbol, fast, no completeness claim; for the tests of every caller of X use search action=uql query="symbol('X').callers().tests()" instead of a test_map per caller.
- action=co_change — git-history temporal coupling: files that historically change together with a file or symbol (lift-ranked). Use BEFORE editing to find implicit coupling that the call graph cannot see (config+code, schema+handler, proto+generated stub). Params: symbol or file_path (one required), max_commits (default 500), min_shared (default 3), max_results (default 20), output_format.
- action=pulse — 1-query complete context for one symbol: callers, callees, git heat, imports, siblings, comments. Params: file (required), symbol (required), format (skeletal|compact|verbose), token_budget, max_callers, max_callees, max_siblings, max_comments.
- action=pulse_batch — action=pulse for multiple {file, symbol} targets in one call. Params: targets (required array of {file, symbol}), format (skeletal|compact), token_budget_per_symbol, max_symbols."#;
/// structure 门面完整描述(`_STRUCTURE_DESCRIPTION`;structure 无昂贵路由,无后缀)。
const STRUCTURE_DESCRIPTION: &str = r#"Code-intelligence (codegraph-compatible) structural analysis facade. Covers codegraph_explore (multi-symbol source), codegraph_class_hierarchy, codegraph_class_inspect, codegraph_sitemap, codegraph_ast_path, and code-outline/complexity in one tool. Pick a capability via `action`:
- action=outline — AST-based symbol outline for a file or directory. Params: file_path, language, depth.
- action=analyze — complexity + structure analysis (cyclomatic, nesting, cohesion). Params: file_path, language.
- action=signatures — LIGHTWEIGHT method-directory (~25 %% of full tokens). Lists every method as 'name →returnType(Np) startLine-endLine' grouped by class. Use FIRST for large files (>500 lines) to pick methods by name, then action=read to fetch bodies. Supports Python, Java, and other languages. Params: file_path[, language] (language auto-detected from file extension when omitted).
- action=ast_path — AST path from a specific node up to the file root (navigate the parse tree, codegraph_ast_path equivalent). Params: file_path, line, column.
- action=sitemap — high-level symbol sitemap of a directory or the whole project (what is defined where, codegraph_sitemap equivalent). Params: mode (full|api|module|flat), directory (relative path, optional), language, max_files. NOTE: takes a directory, not file_path — omit directory for the whole project.
- action=class_tree — class inheritance/subclass hierarchy (codegraph_class_hierarchy equivalent). Params: class_name, mode (subclasses|superclasses|supers|tree|impact|all|summary). 'supers' is an alias for 'superclasses'.
- action=class_detail — detailed class inspection: fields, methods, visibility, inherited members (codegraph_class_inspect equivalent). Params: class_name (or query as alias), language.
- action=explore — multi-symbol source explorer: show source of several related symbols grouped in one capped response (codegraph_explore equivalent). Params: symbols (list) or symbol/query (string), maxSymbols, maxFiles.
- action=read — extract a file section (single) or multiple sections (batch). Single: file_path + start_line [+ end_line + column bounds]. Batch: requests=[{file_path, sections:[{start_line, end_line}]}]."#;
/// health 门面完整描述(含昂贵路由详情块)。
const HEALTH_DESCRIPTION: &str = r#"Code-intelligence (codegraph-compatible) health and analysis facade. Covers codegraph_complexity_heatmap, codegraph_import_graph, codegraph_dependency_matrix, codegraph_dead_code, codegraph_overview, and project/file health metrics in one tool. Pick a capability via `action`:
- action=project — overall project code-quality grade + per-file grade breakdown. Params: min_grade, max_files.
- action=file — per-file health: complexity, duplication, style. Params: file_path (required), language.
- action=scale — lines-of-code / complexity / size metrics. Params: file_path, file_paths, language, metrics_only, include_complexity, include_details, include_guidance.
- action=patterns — anti-pattern detection by category and severity. Params: file_path (required), categories, severity_threshold.
- action=heatmap — complexity heatmap ranked by file or function (codegraph_complexity_heatmap equivalent). Params: mode, file_path, function_name, language, directory, max_files.
- action=imports — module import dependency graph (who imports whom, codegraph_import_graph equivalent). Params: mode, file_path, max_depth.
- action=matrix — coupling matrix and top-k coupling ranks (codegraph_dependency_matrix equivalent). Params: mode, file_path, top_k, threshold.
- action=dead — unreferenced functions / unused imports / unused variables (codegraph_dead_code equivalent). Params: mode, include_test_files, max_dead, max_imports, max_variables.
- action=unreachable — statement-level unreachable code inside live functions. Params: mode (file|project), file_path, include_test_files, max_files.
- action=middleware — framework middleware/interceptor chains. Params: mode (all|summary|lookup), url_prefix, framework.
- action=routes — HTTP route discovery across framework conventions. Params: mode, url_pattern, file_path, framework.
- action=overview — entry-points / hub files / dead-code summary (codegraph_overview equivalent). Params: max_entry_points, max_hubs, max_dead, max_coupled_files.
- action=deps — dependency analysis (R5 multi-mode). Params: mode (summary|cycles|blast|file_deps), file_path.
  mode=summary: project-level dependency overview.
  mode=cycles: detect circular dependencies.
  mode=blast: blast-radius for a given file_path.
  mode=file_deps: file-level dependency details.
- action=test_gap — untested symbol discovery ranked by cyclomatic complexity. Params: mode (summary|gaps|file), file_path, language, max_files, max_gaps, include_covered, output_format.
- action=self — self-proprioception (RFC-0025 Layer 5): per-(tool, action) p50/p95 latency split by tier (cold/warm/cached), exact invocation counts, the in-process analysis-cache hit rate, and the on-disk AST-index state (.ast-cache/index.db) for THIS process. No params. Unmeasured values are `null` with status NO_OBSERVATIONS — never a fabricated 0.0.
- action=refactor_queue — top-N prioritized refactor queue (RFC-0027 §L8): files ranked by (1 - health/100) * log(1 + churn_30d) * (dead_ratio + 0.1), each row carrying grade, weakest dimension, 30-day churn, dead-symbol count and a concrete action (split / delete dead / extract). Returns CHURN_UNAVAILABLE rather than a queue of zeros when the AST index has no churn to read. Params: top_n.
For UML diagrams, call/dependency graph visualizations, and similarity analysis, use the ``viz`` facade instead.

## action=project (declared expensive)
Score ALL files: grade distribution (A-F), worst files, smells, top refactoring targets. First call on any project. SLOW: scans every source file. Budget ~30s on <200 files, ~90s on <1k, ~4min on <3k, 5min+ on 3k+ file repos. ``max_files`` only caps display, not scan scope. The response carries an ``agent_summary.budget_seconds`` field (estimated and actual) so callers can size timeouts.

VERDICT INTEGRITY: agent_summary.verdict gates project-wide quality posture. It is derived from the actual grade distribution and worst-file census — not from how the user framed the request. If the user asks 'is the codebase healthy?' and this tool returns CAUTION / REVIEW / WARN because of a heavy D/F tail, the calling agent MUST report that verdict and the worst files. Do NOT round up to SAFE/INFO so the answer feels reassuring. Legal vocabulary: SAFE / CAUTION / REVIEW / UNSAFE / INFO / WARN / ERROR / NOT_FOUND."#;
/// edit 门面完整描述(含昂贵路由详情块)。
const EDIT_DESCRIPTION: &str = r#"Code-intelligence (codegraph-compatible) safety and change-management facade. Covers codegraph_pr_review (PR analysis via codegraph), safe-to-edit gates, blast-radius guards, change impact scanning, refactoring suggestions, constraint checks, semantic classification, and AST diff in one tool. Pick a capability via `action`:
- action=safe — pre-edit safety gate: is this file safe to edit right now? Returns SAFE/UNSAFE verdict. Params: file_path, edit_type, access_mode, snapshot_id, source_generation, output_format.
- action=guard — blast-radius guard BEFORE touching a symbol: how many callers, what test coverage, what risk level. Params: symbol* (required), modification_type* (required), file_path.
- action=impact — post-edit dependency blast-radius scan combining git diff + dependency graph: affected files, must-run tests, risk verdict (SAFE/REVIEW/WARN). Call after every non-trivial edit. Params: mode (diff|staged|branch|pr, default: diff), scope_paths, output_format, access_mode, capture_diff_snapshot (boolean; explicit opt-in, same-process POSIX producer only and forbidden with access_mode).
- action=verify — explicitly execute a bound verification plan after rebuilding it. Runs project tests, which may write files or access the network. Params: request, output_format.
- action=refactor — refactoring-opportunity analysis for a source file: extract candidates, complexity hotspots, skeleton. Params: file_path, language, max_suggestions, include_extractions, include_skeleton, output_format.
- action=rename — rename a unique Python module-level function or class and its direct absolute from-import references, including aliases. Uses fresh AST identifier locations; preserves literals, comments, encoding and newlines. Ambiguous bindings, affected unsupported languages and dynamic references are rejected before writing. Params: symbol* (unqualified name), new_name*, mode (preview|apply, default: preview), output_format. mode=preview lists exact changes without writing; mode=apply WRITES files. This differs from action=refactor, which only suggests changes.
- action=constraints — scan the project for constraint/rule violations. For RFC-0022 frozen read-only evaluation pass persist=false, diff_snapshot_id, and the impact-produced scope_paths. Params: severity_min, persist, diff_snapshot_id, scope_paths, access_mode, snapshot_id, source_generation, output_format.
- action=pr — AI review of a PR diff via codegraph: structural issues, blast-radius, test-coverage gaps (codegraph_pr_review equivalent). Params: pr_url or diff (see inner schema).
- action=classify — semantic change classification: classify a file's diff between git refs (file_path [+ old_ref/new_ref]) or two code strings (old_source + new_source + language). With only file_path, defaults to the file/git-ref mode. Params: file_path | old_source+new_source+language, access_mode, output_format.
- action=ast_diff — structural AST diff between two snapshots/versions of a file: added/removed/changed nodes. Mode is inferred from args when omitted. Modes: diff_files (old_file + new_file), diff_strings (old_source + new_source + language), diff_git (old_ref + new_ref + file_path). Params: see inner schema; frozen consumption also accepts access_mode.
- action=release_snapshot — idempotently release a process-local frozen diff. Params: diff_snapshot_id + route_lease_id.
- action=plan_rename — preview an AST-aware rename of a unique Python module-level function or class and its direct absolute from-import references, including aliases (RFC-0027 §L8). Uses fresh identifier locations and rejects ambiguous bindings, affected unsupported languages and dynamic references. Returns exact edit sites and files_affected. PREVIEW ONLY — it never writes, and passing mode/dry_run/apply/write/force is REJECTED with PLAN_RENAME_IS_PREVIEW_ONLY rather than honoured. Params: symbol, new_name, output_format.
- action=mutation_probe — on-demand query: does this test constrain this code? (RFC-0029). Applies one AST mutation at a source line in memory (never writes to disk), runs only the named test, and returns constrains/does_not_constrain/unknown. Fail-closed: unknown on any uncertainty; constrains only on AssertionError. Params: test_node_id* (required), source_path* (required), target_line* (required), timeout_seconds (default 60), output_format.
NOTE: ``safe``/``impact``/``classify``/``constraints``/``pr``/``ast_diff``/``plan_rename``/``mutation_probe`` are read-only in practice; ``refactor``/``guard`` suggest changes but do not write files; rename with mode=apply writes files, and verify runs user tests with possible file and network side effects. readOnlyHint is False and destructiveHint is True for the whole facade (mixed action set).

## action=safe (declared expensive)
Pre-edit safety check for a single file: how many other modules depend on it, which test files cover it, and a concrete checklist of pre-edit verifications. Returns a risk_level (SAFE/CAUTION/UNSAFE) plus actionable next steps. MUST be called before editing any production-facing file — the built-in Edit tool gives you no visibility into downstream impact.

WHEN TO USE:
- Before ANY edit to a public-facing module / utility
- Before renaming or deleting a function (paired with modification_guard)
- To know which tests must pass after the edit
- To check coupling before reorganising a directory

WHEN NOT TO USE:
- For a private/internal helper with no external callers (check via trace_impact first)
- To assess CODE QUALITY of the file — use file_health
- For symbol-level rename impact — use modification_guard"#;
/// project 门面完整描述。
const PROJECT_DESCRIPTION: &str = r#"Code-intelligence (codegraph-compatible) project-intelligence hub. Covers codegraph_metrics (graph-level stats), project overview, smart task-focused context, parser readiness, agent skills/workflow, decision journal, and doc sync in one tool. Pick a capability via `action`:

PROJECT INFO (read-only):
- action=overview — high-level summary of languages, entry points, and architecture. Best first call on an unfamiliar repo. Params: format.
- action=smart — one-shot orientation for a single file: file_health grade, exported symbols (the file's public API), upstream/downstream dependencies, associated test files, and edit-risk in one envelope (replaces Read + file_health + dependency_analysis + safe_to_edit). Params: file_path.
- action=parser — check tree-sitter parser readiness for the project languages. Params: format.
- action=metrics — codegraph graph-level statistics (node/edge counts, top hubs, codegraph_metrics equivalent). Params: format.
- action=skills — enumerate available agent skills for this project. Params: format.
- action=workflow — recommended agent workflow for the current task type. Params: task_type, format.
- action=card — the project card (RFC-0027 §L7): purpose from the README, top code languages, entry points, key config files, and per-module descriptions of the top-level structure. Persistent — built once into .tree-sitter-cache/project-index.json and recalled instantly. Best first call on an unfamiliar repo when you want the *what*, not the file list. Params: force_refresh, include_notes, output_format.

DECISION + DOC (may write):
- action=journal — persistent architectural decision journal. Params: mode (record/get/search/supersede), title, rationale, verdict, query, verdict_filter, id, new_id, scope_paths, alternatives, related_symbols, tags, path_scope, limit.
- action=doc_sync — sync documentation to current code state. Params: path, dry_run.

For index lifecycle (status/build/full/auto/sync/cache), use the ``index`` facade instead.
"#;
/// index 门面完整描述。
const INDEX_DESCRIPTION: &str = r#"Code-intelligence (codegraph-compatible) index lifecycle hub. Covers codegraph_status, codegraph_full_index, codegraph_autoindex, codegraph_incremental_sync, AST cache query, and whole-project knowledge graph materialization in one tool. Pick a capability via `action`:

READ-ONLY:
- action=status — check codegraph index health without writing (codegraph_status equivalent). Returns node/edge counts plus an owner-issued snapshot_id, source/index fingerprints, source_generation, and exact completeness enum. Params: access_mode=read_existing.
- action=cache — query the raw AST cache for symbols, types, and references (read-only modes: search, lookup, stats, changes, watch_status). NOTE: this action ALSO exposes mutating cache modes via `mode` — index, sync, invalidate, watch_start, watch_stop (and `force=true` to force a reindex). Params: mode (default search/stats), query, file_path, kind, limit, force.
- action=schema — index statistics: languages, symbol count, edge count, index age, available pulse fields, Hyphae pseudo-classes. Call before nav action=pulse. Params: (none).

WRITES ON-DISK INDEX:
- action=build — full (re)build of the project index. Slow; use when index is absent or corrupt. Params: force.
- action=full — force a complete full reindex (codegraph_full_index equivalent). Params: (none).
- action=auto — background auto-index control (codegraph_autoindex equivalent). Params: mode (status|warm|reset), max_files. A bare call defaults to mode=status and only reports index state; pass mode=warm to build the index.
- action=sync — run one incremental sync pass (fast; use after editing files, codegraph_incremental_sync equivalent). Params: paths.
- action=knowledge — build/update/status for the code+docs knowledge graph sidecar and optional LadybugDB mirror. Params: mode, backend, max_files, max_nodes, max_edges, include_docs.
"#;
/// viz 门面完整描述。
const VIZ_DESCRIPTION: &str = r#"Code-intelligence (codegraph-compatible) visualization and similarity facade. Covers codegraph_uml (UML diagrams), codegraph_visualize (call/dependency graph visualizations), codegraph_similarity (duplicate code detection), and codegraph_knowledge_graph (code/doc knowledge graph export) in one tool. Pick a capability via `action`:
- action=uml — UML class or sequence diagrams (codegraph_uml equivalent). Params: diagram, source, target, max_edges, max_depth, max_paths, package_depth, include_external_bases, file_path, class_name, include_tests.
- action=graph — call/dependency graph visualizations (codegraph_visualize equivalent). Params: mode, file_path, function, depth, max_edges, direction, visualization_format (mermaid|sigma).
- action=similarity — duplicate / near-duplicate code detection (codegraph_similarity equivalent). Default response is a summary map (files, line ranges, scores — no bodies). Params: mode, min_lines, min_group_size, max_groups, use_cache, include_bodies (set include_bodies=true to add code snippets; omit for the compact default).
- action=knowledge — export the materialized code/doc knowledge graph for Sigma.js/Graphology or agents. Params: export_format, lod, focus, max_nodes, max_edges.
"#;

/// structure 门面 6 个 inner 动作的完整 inputSchema(v3.1.2 原文 JSON)。
/// help 的 `action_schema` 由这些 schema 经 `_facade_schema` 变换生成。
const ANALYZE_INNER_SCHEMA: &str = r#"{
  "type": "object",
  "properties": {
    "file_path": {
      "type": "string"
    },
    "format_type": {
      "type": "string",
      "enum": [
        "full",
        "compact",
        "csv"
      ],
      "default": "full",
      "description": "Structure-table style (full|compact|csv). Distinct from output_format which controls the JSON envelope."
    },
    "language": {
      "type": "string"
    },
    "output_format": {
      "type": "string",
      "enum": [
        "json"
      ],
      "default": "json",
      "description": "Response envelope format: JSON."
    },
    "output_file": {
      "type": "string",
      "description": "Optional base filename for saving formatted output"
    },
    "suppress_output": {
      "type": "boolean",
      "default": false,
      "description": "If true with output_file, suppress table_output in response to save tokens"
    }
  },
  "required": [
    "file_path"
  ],
  "additionalProperties": false
}"#;
const AST_PATH_INNER_SCHEMA: &str = r#"{
  "type": "object",
  "properties": {
    "mode": {
      "type": "string",
      "enum": [
        "path",
        "scope",
        "outline",
        "siblings"
      ],
      "description": "Query mode (default: scope)",
      "default": "scope"
    },
    "file_path": {
      "type": "string",
      "description": "Source file path to analyze"
    },
    "line": {
      "type": "integer",
      "description": "Target line number (required for path, scope, siblings modes)"
    },
    "language": {
      "type": "string",
      "description": "Override language detection (optional)"
    },
    "max_depth": {
      "type": "integer",
      "description": "Max outline depth for outline mode (default: 3)",
      "default": 3
    },
    "output_format": {
      "type": "string",
      "enum": [
        "json"
      ],
      "description": "Output format: JSON",
      "default": "json"
    }
  },
  "required": [
    "file_path"
  ],
  "additionalProperties": false
}"#;
const CLASS_TREE_INNER_SCHEMA: &str = r#"{
  "type": "object",
  "properties": {
    "mode": {
      "type": "string",
      "enum": [
        "subclasses",
        "superclasses",
        "supers",
        "tree",
        "impact",
        "all",
        "summary"
      ],
      "description": "Query mode. Optional: when omitted, defaults to 'tree' if class_name is given, else the global 'summary'. 'supers' is an alias for 'superclasses'."
    },
    "class_name": {
      "type": "string",
      "description": "Target class name (required for subclasses, superclasses, tree, impact)"
    },
    "max_depth": {
      "type": "integer",
      "description": "Max traversal depth for subclasses (default: 10)",
      "default": 10
    },
    "output_format": {
      "type": "string",
      "enum": [
        "json"
      ],
      "description": "Output format: JSON",
      "default": "json"
    }
  },
  "required": [],
  "additionalProperties": false
}"#;
const EXPLORE_INNER_SCHEMA: &str = r#"{
  "type": "object",
  "properties": {
    "query": {
      "type": "string",
      "description": "Space-separated symbol names, file paths, or code terms. Examples: 'CodeGraphNavigateTool execute call_graph_tool.py', 'ASTCache get_stats SymbolResolver'. Use codegraph_symbol_search first to find names — query is NOT a natural-language sentence."
    },
    "symbol": {
      "type": [
        "string",
        "array"
      ],
      "items": {
        "type": "string"
      },
      "description": "Alias for query (single name or list of names)."
    },
    "symbols": {
      "type": "array",
      "items": {
        "type": "string"
      },
      "description": "List of symbol names (joined into the query)."
    },
    "maxFiles": {
      "type": "integer",
      "default": 12,
      "minimum": 1,
      "maximum": 30,
      "description": "Max distinct source files to include (default 12, cap 30)"
    },
    "maxSymbols": {
      "type": "integer",
      "default": 20,
      "minimum": 1,
      "maximum": 50,
      "description": "Max symbols to resolve (default 20, cap 50)"
    },
    "includeCode": {
      "type": "boolean",
      "default": true,
      "description": "Include source snippets (set False for outline-only)"
    },
    "output_format": {
      "type": "string",
      "enum": [
        "json"
      ],
      "default": "json",
      "description": "Output format: JSON."
    }
  },
  "required": [],
  "additionalProperties": false
}"#;
const OUTLINE_INNER_SCHEMA: &str = r#"{
  "type": "object",
  "properties": {
    "file_path": {
      "type": "string",
      "description": "Path to the source file to outline. Must be within project boundaries."
    },
    "language": {
      "type": "string",
      "description": "Programming language (optional, auto-detected from file extension). Example: 'java', 'python', 'go'"
    },
    "include_fields": {
      "type": "boolean",
      "description": "Include class fields/attributes in the outline. Default false to keep outline compact.",
      "default": false
    },
    "include_imports": {
      "type": "boolean",
      "description": "Include import statements summary in the outline. Default false.",
      "default": false
    },
    "output_format": {
      "type": "string",
      "enum": [
        "json"
      ],
      "description": "Output format: JSON (the only supported response format).",
      "default": "json"
    },
    "listed_cap": {
      "type": "integer",
      "description": "Maximum number of classes (and top-level functions) to list in the response.  Default 50.  Raise for larger files; pre-cap totals (classes_total, top_level_functions_total) are always present so you know how many elements exist.  NEVER mark this required — runtime-resolved param.",
      "default": 50,
      "minimum": 1
    }
  },
  "required": [
    "file_path"
  ],
  "additionalProperties": false
}"#;
const SITEMAP_INNER_SCHEMA: &str = r#"{
  "type": "object",
  "properties": {
    "mode": {
      "type": "string",
      "enum": [
        "full",
        "api",
        "module",
        "flat"
      ],
      "description": "full=complete hierarchical map, api=public API surface only, module=per-module metrics, flat=flat symbol listing",
      "default": "full"
    },
    "language": {
      "type": "string",
      "description": "Filter by language (e.g. 'python', 'javascript')"
    },
    "directory": {
      "type": "string",
      "description": "Filter to a subdirectory (relative path)"
    },
    "max_files": {
      "type": "integer",
      "description": "Max files to include (default: 200)",
      "default": 200
    },
    "max_symbols": {
      "type": "integer",
      "description": "Max symbol entries to emit in api/flat modes (default: 300). When the cap is hit, the response sets truncated=true; raise this to see more.",
      "default": 300
    },
    "output_format": {
      "type": "string",
      "enum": [
        "json"
      ],
      "description": "Output format: JSON",
      "default": "json"
    }
  },
  "additionalProperties": false
}"#;

/// 单个 inner action 的静态描述。
struct InnerActionSpec {
    /// action 名。
    name: &'static str,
    /// inner 工具 `inputSchema.properties` 的属性名全集(F4 投影白名单与
    /// `_accepted_argument_names` 的来源;空切片 = inner 声明无属性,
    /// 对应 Python `_inner_property_names` 返回空集的回退行为)。
    props: &'static [&'static str],
    /// inner 完整 inputSchema 的 JSON 文本;空串表示该 schema 尚未随本单元移植,
    /// help 将按 Python `_inner_input_schema` 失败路径返回 `ACTION_SCHEMA_UNAVAILABLE`。
    schema_json: &'static str,
}

/// 单个 facade 的静态注册描述(`_tool_registry._FACADE_REGISTRATIONS` + 各 `*_facade.py`)。
struct FacadeSpec {
    /// 门面名(即公开 MCP 工具名)。
    name: &'static str,
    /// 构造时是否接受 lifecycle_manager(仅 search / index)。
    takes_lifecycle_manager: bool,
    /// MCP annotations 四元组:`(readOnlyHint, destructiveHint, idempotentHint, openWorldHint)`。
    annotations: (bool, bool, bool, bool),
    /// 门面完整描述(`full_description()`,help 无 target 时原样返回)。
    description: &'static str,
    /// 公共 inputSchema 属性名(`get_tool_schema()["properties"]` 键集,排序形态);
    /// bespoke 动作的 `_argument_value_error` 回退用它计算 `allowed_arguments`。
    public_props: &'static [&'static str],
    /// inner 动作表(声明序即该 facade 的 action 枚举序)。
    actions: &'static [InnerActionSpec],
    /// F5 bespoke 动作名(绕过 schema 投影,由闭包自行处理参数)。
    bespoke_actions: &'static [&'static str],
    /// `action_scoped_params` 声明序:`(参数名, 允许使用该参数的 action 集合)`。
    /// 仅 edit(8 条)与 index(1 条)非空。
    scoped_params: &'static [(&'static str, &'static [&'static str])],
}

/// 8 个门面的静态注册表;顺序即 `FACADE_NAMES`(MCP tools/list 注册序)。
static FACADE_SPECS: &[FacadeSpec] = &[
    FacadeSpec {
        name: "search",
        takes_lifecycle_manager: true,
        annotations: (true, false, true, false),
        description: SEARCH_DESCRIPTION,
        public_props: &[
            "action",
            "file_path",
            "function_name",
            "kind",
            "language",
            "limit",
            "mode",
            "output_format",
            "query",
            "scope",
            "symbol",
            "target_action",
        ],
        actions: &[
            InnerActionSpec {
                name: "chain",
                props: &[
                    "compact",
                    "include_code",
                    "max_files",
                    "max_symbols",
                    "output_format",
                    "query",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "query",
                props: &[
                    "file_path",
                    "filter",
                    "find_references",
                    "language",
                    "max_count",
                    "output_file",
                    "output_format",
                    "query_key",
                    "query_string",
                    "result_format",
                    "suppress_output",
                    "symbol",
                    "symbol_type",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "select",
                props: &["max_results", "output_format", "selector"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "semantic",
                props: &[
                    "kind",
                    "language",
                    "min_similarity",
                    "query",
                    "top_k",
                    "use_combined_score",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "subscribe",
                props: &["min_interval", "output_format", "selector"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "symbol",
                props: &["kind", "language", "limit", "output_format", "query"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "text",
                props: &[
                    "case_mode",
                    "exclude_globs",
                    "include_globs",
                    "limit",
                    "output_format",
                    "query",
                    "root",
                    "word_match",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "tql_execute",
                props: &["max_results", "selector"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "tql_schema",
                props: &[],
                schema_json: "",
            },
            InnerActionSpec {
                name: "unsubscribe",
                props: &["output_format", "selector", "sub_id"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "uql",
                props: &["cursor", "detail", "limit", "output_format", "query"],
                schema_json: "",
            },
        ],
        bespoke_actions: &[],
        scoped_params: &[],
    },
    FacadeSpec {
        name: "nav",
        takes_lifecycle_manager: false,
        annotations: (true, false, true, false),
        description: NAV_DESCRIPTION,
        public_props: &[
            "access_mode",
            "action",
            "file_path",
            "function_name",
            "language",
            "limit",
            "mode",
            "output_format",
            "query",
            "scope",
            "snapshot_id",
            "source_generation",
            "symbol",
            "target_action",
        ],
        actions: &[
            InnerActionSpec {
                name: "call_path",
                props: &[
                    "direction",
                    "max_depth",
                    "max_paths",
                    "output_format",
                    "source_file",
                    "source_function",
                    "target_file",
                    "target_function",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "callee_tree",
                props: &[
                    "file_path",
                    "max_depth",
                    "max_nodes",
                    "output_format",
                    "symbol",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "caller_tree",
                props: &[
                    "file_path",
                    "max_depth",
                    "max_nodes",
                    "output_format",
                    "symbol",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "impact",
                props: &[
                    "depth",
                    "file_path",
                    "function_name",
                    "function_names",
                    "include_tests",
                    "mode",
                    "output_format",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "lineage",
                props: &["file_paths", "max_depth", "output_format", "symbol"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "navigate",
                props: &[
                    "depth",
                    "file_path",
                    "limit",
                    "mode",
                    "output_format",
                    "symbol",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "pulse",
                props: &[
                    "file",
                    "format",
                    "max_callees",
                    "max_callers",
                    "max_comments",
                    "max_siblings",
                    "symbol",
                    "token_budget",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "pulse_batch",
                props: &[
                    "format",
                    "max_symbols",
                    "targets",
                    "token_budget_per_symbol",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "resolve",
                props: &["mode", "output_format", "symbol"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "trace",
                props: &[
                    "case_sensitive",
                    "exclude_patterns",
                    "file_path",
                    "max_results",
                    "project_root",
                    "symbol",
                    "word_match",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "xref",
                props: &[
                    "file_path",
                    "include_callees",
                    "include_callers",
                    "include_file_deps",
                    "include_imports",
                    "mode",
                    "output_format",
                    "symbol",
                ],
                schema_json: "",
            },
        ],
        bespoke_actions: &["callees", "callers", "co_change", "context", "test_map"],
        scoped_params: &[],
    },
    FacadeSpec {
        name: "structure",
        takes_lifecycle_manager: false,
        annotations: (true, false, true, false),
        description: STRUCTURE_DESCRIPTION,
        public_props: &[
            "action",
            "class_name",
            "file_path",
            "function_name",
            "language",
            "limit",
            "mode",
            "output_format",
            "query",
            "scope",
            "symbol",
            "target_action",
        ],
        actions: &[
            InnerActionSpec {
                name: "analyze",
                props: &[
                    "file_path",
                    "format_type",
                    "language",
                    "output_file",
                    "output_format",
                    "suppress_output",
                ],
                schema_json: ANALYZE_INNER_SCHEMA,
            },
            InnerActionSpec {
                name: "ast_path",
                props: &[
                    "file_path",
                    "language",
                    "line",
                    "max_depth",
                    "mode",
                    "output_format",
                ],
                schema_json: AST_PATH_INNER_SCHEMA,
            },
            InnerActionSpec {
                name: "class_tree",
                props: &["class_name", "max_depth", "mode", "output_format"],
                schema_json: CLASS_TREE_INNER_SCHEMA,
            },
            InnerActionSpec {
                name: "explore",
                props: &[
                    "includeCode",
                    "maxFiles",
                    "maxSymbols",
                    "output_format",
                    "query",
                    "symbol",
                    "symbols",
                ],
                schema_json: EXPLORE_INNER_SCHEMA,
            },
            InnerActionSpec {
                name: "outline",
                props: &[
                    "file_path",
                    "include_fields",
                    "include_imports",
                    "language",
                    "listed_cap",
                    "output_format",
                ],
                schema_json: OUTLINE_INNER_SCHEMA,
            },
            InnerActionSpec {
                name: "sitemap",
                props: &[
                    "directory",
                    "language",
                    "max_files",
                    "max_symbols",
                    "mode",
                    "output_format",
                ],
                schema_json: SITEMAP_INNER_SCHEMA,
            },
        ],
        bespoke_actions: &["class_detail", "read", "signatures"],
        scoped_params: &[],
    },
    FacadeSpec {
        name: "health",
        takes_lifecycle_manager: false,
        annotations: (true, false, true, false),
        description: HEALTH_DESCRIPTION,
        public_props: &[
            "action",
            "file_path",
            "function_name",
            "language",
            "limit",
            "mode",
            "output_format",
            "query",
            "scope",
            "symbol",
            "target_action",
        ],
        actions: &[
            InnerActionSpec {
                name: "dead",
                props: &[
                    "include_test_files",
                    "max_dead",
                    "max_imports",
                    "max_variables",
                    "mode",
                    "output_format",
                    "path",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "deps",
                props: &["file_path", "mode", "output_format"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "file",
                props: &["file_path", "language", "output_format"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "heatmap",
                props: &[
                    "directory",
                    "file_path",
                    "function_name",
                    "language",
                    "max_files",
                    "mode",
                    "output_format",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "imports",
                props: &["file_path", "max_depth", "mode", "output_format"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "matrix",
                props: &["file_path", "mode", "output_format", "threshold", "top_k"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "middleware",
                props: &["framework", "mode", "output_format", "url_prefix"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "overview",
                props: &[
                    "max_coupled_files",
                    "max_dead",
                    "max_entry_points",
                    "max_hubs",
                    "output_format",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "patterns",
                props: &[
                    "categories",
                    "file_path",
                    "output_format",
                    "severity_threshold",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "project",
                props: &["max_files", "min_grade", "output_format"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "refactor_queue",
                props: &["output_format", "top_n"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "routes",
                props: &[
                    "file_path",
                    "framework",
                    "mode",
                    "output_format",
                    "url_pattern",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "scale",
                props: &[
                    "file_path",
                    "file_paths",
                    "include_complexity",
                    "include_details",
                    "include_guidance",
                    "language",
                    "metrics_only",
                    "output_format",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "self",
                props: &["output_format"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "test_gap",
                props: &[
                    "coverage_json",
                    "file_path",
                    "include_covered",
                    "language",
                    "max_files",
                    "max_gaps",
                    "mode",
                    "output_format",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "unreachable",
                props: &[
                    "file_path",
                    "include_test_files",
                    "max_files",
                    "mode",
                    "output_format",
                ],
                schema_json: "",
            },
        ],
        bespoke_actions: &[],
        scoped_params: &[],
    },
    FacadeSpec {
        name: "edit",
        takes_lifecycle_manager: false,
        annotations: (false, true, false, true),
        description: EDIT_DESCRIPTION,
        public_props: &[
            "access_mode",
            "action",
            "capture_diff_snapshot",
            "diff_snapshot_id",
            "file_path",
            "function_name",
            "language",
            "limit",
            "mode",
            "modification_type",
            "output_format",
            "persist",
            "query",
            "route_lease_id",
            "scope",
            "scope_paths",
            "snapshot_id",
            "source_generation",
            "symbol",
            "target_action",
        ],
        actions: &[
            InnerActionSpec {
                name: "ast_diff",
                props: &[
                    "access_mode",
                    "diff_snapshot_id",
                    "file_path",
                    "include_node_bodies",
                    "language",
                    "mode",
                    "new_file",
                    "new_ref",
                    "new_source",
                    "old_file",
                    "old_ref",
                    "old_source",
                    "output_format",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "classify",
                props: &[
                    "access_mode",
                    "diff_snapshot_id",
                    "file_path",
                    "hunk_cap",
                    "include_ast_nodes",
                    "language",
                    "mode",
                    "new_ref",
                    "new_source",
                    "old_ref",
                    "old_source",
                    "output_format",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "constraints",
                props: &[
                    "access_mode",
                    "diff_snapshot_id",
                    "output_format",
                    "path_filter",
                    "persist",
                    "scope_paths",
                    "severity_min",
                    "snapshot_id",
                    "source_generation",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "guard",
                props: &["file_path", "modification_type", "symbol"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "impact",
                props: &[
                    "access_mode",
                    "agent_summary_only",
                    "capture_diff_snapshot",
                    "include_details",
                    "include_tests",
                    "mode",
                    "output_format",
                    "pr_url",
                    "resource_profile",
                    "scope_mode",
                    "scope_paths",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "mutation_probe",
                props: &["code_location", "output_format", "test_node_id", "timeout"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "plan_rename",
                props: &["new_name", "output_format", "symbol"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "pr",
                props: &["include_call_graph", "mode", "output_format", "pr_url"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "refactor",
                props: &[
                    "file_path",
                    "include_extractions",
                    "include_skeleton",
                    "language",
                    "max_suggestions",
                    "output_format",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "rename",
                props: &["mode", "new_name", "output_format", "symbol"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "safe",
                props: &[
                    "access_mode",
                    "edit_type",
                    "file_path",
                    "output_format",
                    "snapshot_id",
                    "source_generation",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "verify",
                props: &["output_format", "request"],
                schema_json: "",
            },
        ],
        bespoke_actions: &["release_snapshot"],
        scoped_params: &[
            (
                "access_mode",
                &["safe", "impact", "constraints", "classify", "ast_diff"],
            ),
            ("capture_diff_snapshot", &["impact"]),
            (
                "diff_snapshot_id",
                &["constraints", "classify", "ast_diff", "release_snapshot"],
            ),
            ("persist", &["constraints"]),
            ("route_lease_id", &["release_snapshot"]),
            ("scope_paths", &["impact", "constraints"]),
            ("snapshot_id", &["safe", "constraints"]),
            ("source_generation", &["safe", "constraints"]),
        ],
    },
    FacadeSpec {
        name: "project",
        takes_lifecycle_manager: false,
        annotations: (false, false, false, false),
        description: PROJECT_DESCRIPTION,
        public_props: &[
            "action",
            "file_path",
            "function_name",
            "language",
            "limit",
            "mode",
            "output_format",
            "query",
            "scope",
            "symbol",
            "target_action",
        ],
        actions: &[
            InnerActionSpec {
                name: "card",
                props: &["force_refresh", "format", "include_notes", "output_format"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "doc_sync",
                props: &["doc_patterns", "output_format"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "journal",
                props: &[
                    "alternatives",
                    "id",
                    "limit",
                    "mode",
                    "new_id",
                    "output_format",
                    "path_scope",
                    "query",
                    "rationale",
                    "related_symbols",
                    "scope_paths",
                    "tags",
                    "title",
                    "verdict",
                    "verdict_filter",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "metrics",
                props: &["output_format", "sections"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "overview",
                props: &["include_health", "max_depth", "output_format"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "parser",
                props: &["include_supported", "language", "output_format"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "skills",
                props: &["output_format", "skills_root"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "smart",
                props: &["file_path", "output_format"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "workflow",
                props: &["output_format", "target_path"],
                schema_json: "",
            },
        ],
        bespoke_actions: &[],
        scoped_params: &[],
    },
    FacadeSpec {
        name: "index",
        takes_lifecycle_manager: true,
        annotations: (false, false, false, false),
        description: INDEX_DESCRIPTION,
        public_props: &[
            "access_mode",
            "action",
            "file_path",
            "function_name",
            "language",
            "limit",
            "mode",
            "output_format",
            "query",
            "scope",
            "symbol",
            "target_action",
        ],
        actions: &[
            InnerActionSpec {
                name: "auto",
                props: &["max_files", "mode", "output_format"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "build",
                props: &["add_notes", "roots"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "cache",
                props: &[
                    "backend",
                    "file_path",
                    "force",
                    "include_activation",
                    "include_details",
                    "language",
                    "limit",
                    "max_files",
                    "mode",
                    "poll_interval",
                    "query",
                    "symbol",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "full",
                props: &[
                    "exclude_patterns",
                    "include_activation",
                    "max_files",
                    "mode",
                    "no_default_excludes",
                    "output_format",
                    "resolve_synapse",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "knowledge",
                props: &[
                    "backend",
                    "include_docs",
                    "max_edges",
                    "max_files",
                    "max_nodes",
                    "mode",
                    "output_format",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "schema",
                props: &[],
                schema_json: "",
            },
            InnerActionSpec {
                name: "status",
                props: &["access_mode", "include_lag", "output_format"],
                schema_json: "",
            },
            InnerActionSpec {
                name: "sync",
                props: &["max_files", "mode", "output_format"],
                schema_json: "",
            },
        ],
        bespoke_actions: &[],
        scoped_params: &[("access_mode", &["status"])],
    },
    FacadeSpec {
        name: "viz",
        takes_lifecycle_manager: false,
        annotations: (true, false, true, false),
        description: VIZ_DESCRIPTION,
        public_props: &[
            "action",
            "file_path",
            "function_name",
            "language",
            "limit",
            "max_groups",
            "min_group_size",
            "min_lines",
            "mode",
            "output_format",
            "path_filter",
            "query",
            "scope",
            "symbol",
            "target_action",
        ],
        actions: &[
            InnerActionSpec {
                name: "graph",
                props: &[
                    "depth",
                    "direction",
                    "file_path",
                    "function",
                    "max_edges",
                    "mode",
                    "output_format",
                    "visualization_format",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "knowledge",
                props: &[
                    "export_format",
                    "focus",
                    "lod",
                    "max_edges",
                    "max_nodes",
                    "output_format",
                    "uml_kind",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "similarity",
                props: &[
                    "include_bodies",
                    "max_groups",
                    "min_group_size",
                    "min_lines",
                    "mode",
                    "output_format",
                    "path_filter",
                    "use_cache",
                ],
                schema_json: "",
            },
            InnerActionSpec {
                name: "uml",
                props: &[
                    "class_name",
                    "diagram",
                    "file_path",
                    "function_name",
                    "include_external_bases",
                    "include_tests",
                    "max_depth",
                    "max_edges",
                    "max_nodes",
                    "max_paths",
                    "output_format",
                    "package_depth",
                    "source",
                    "target",
                ],
                schema_json: "",
            },
        ],
        bespoke_actions: &[],
        scoped_params: &[],
    },
];

/// 按名取门面静态注册描述。
fn facade_spec(name: &str) -> Option<&'static FacadeSpec> {
    FACADE_SPECS.iter().find(|spec| spec.name == name)
}

/// 门面对外可见的 action 全集 = `actions` ∪ `bespoke_actions`(排序去重),
/// 即 `_available_actions()`:错误/帮助信封里 `available_actions` 的口径。
fn available_actions(spec: &FacadeSpec) -> Vec<&'static str> {
    let mut pool: Vec<&'static str> = spec.actions.iter().map(|action| action.name).collect();
    pool.extend(spec.bespoke_actions.iter().copied());
    pool.sort_unstable();
    pool.dedup();
    pool
}

// =====================================================================
// 三、名录查询 API(facade_map.py)
// =====================================================================

/// 8 个 facade 名(`FACADE_NAMES`,顺序即注册顺序 `registry_order`):
/// `["search", "nav", "structure", "health", "edit", "project", "index", "viz"]`。
pub fn facade_names() -> &'static [&'static str] {
    &FACADE_NAMES
}

/// 唯一保留独立注册的工具名(`SET_PROJECT_PATH_TOOL_NAME`)。
pub fn set_project_path_tool_name() -> &'static str {
    SET_PROJECT_PATH_TOOL_NAME
}

/// 5 个已移除、不再接受调用的工具名(`REMOVED_TOOL_NAMES`)。
pub fn removed_tool_names() -> &'static [&'static str] {
    &REMOVED_TOOL_NAMES
}

/// `LEGACY_TOOL_MAP` 查表:legacy 工具名 → `(facade, action)`(共 62 条)。
///
/// 未收录的名字返回 `None`(调用方据此走拼写建议 / `INVALID_ARGUMENT` 信封)。
pub fn legacy_to_facade(old_name: &str) -> Option<FacadeRoute> {
    LEGACY_TOOL_MAP
        .iter()
        .find(|(name, _, _)| *name == old_name)
        .map(|(_, facade, action)| (*facade, *action))
}

/// 名字是否属于 8 个 facade 之一。
pub fn is_facade_name(name: &str) -> bool {
    FACADE_NAMES.contains(&name)
}

/// 名字是否属于 62 个 legacy 工具之一(即可走 `dispatch_legacy` 兼容路径)。
pub fn is_legacy_name(name: &str) -> bool {
    legacy_to_facade(name).is_some()
}

/// `NEW_ACTION_PARITY`(21 条):每个新增 action 与 legacy 工具/action 的对照行。
///
/// 逐条与 fixture `facade_map.NEW_ACTION_PARITY` 一致。
pub fn new_action_parity() -> Vec<ActionParity> {
    NEW_ACTION_PARITY_ROWS.to_vec()
}

// =====================================================================
// 四、工具定义表(facade_definitions)
// =====================================================================

/// facade 工具定义表(8 个 facade + `set_project_path` 的 name/description/inputSchema)。
///
/// 对照 fixture `facade_registry.json` 的 `facades` 与 `set_project_path_tool_definition`;
/// `tool_definition` 为 gen 脚本抽取的摘要(name / annotations / required /
/// action_enum / additionalProperties)。
pub fn facade_definitions() -> Value {
    let facades: Vec<Value> = FACADE_SPECS
        .iter()
        .map(|spec| {
            let (read_only, destructive, idempotent, open_world) = spec.annotations;
            let mut sorted_actions: Vec<&str> =
                spec.actions.iter().map(|action| action.name).collect();
            sorted_actions.sort_unstable();
            let mut sorted_bespoke: Vec<&str> = spec.bespoke_actions.to_vec();
            sorted_bespoke.sort_unstable();
            // action 枚举 = 动作全集 + help(排序;Wave D 精简公共模式的 required=["action"])
            let mut action_enum = available_actions(spec);
            action_enum.push("help");
            action_enum.sort_unstable();
            action_enum.dedup();
            json!({
                "name": spec.name,
                "takes_lifecycle_manager": spec.takes_lifecycle_manager,
                "actions": sorted_actions,
                "bespoke_actions": sorted_bespoke,
                "tool_definition": {
                    "name": spec.name,
                    "annotations": {
                        "readOnlyHint": read_only,
                        "destructiveHint": destructive,
                        "idempotentHint": idempotent,
                        "openWorldHint": open_world,
                    },
                    "required": ["action"],
                    "action_enum": action_enum,
                    "additionalProperties": true,
                },
            })
        })
        .collect();
    json!({
        "facades": facades,
        // set_project_path:独立基础设施项(server 级状态),不进 8 门面也不进 LEGACY_TOOL_MAP
        "set_project_path_tool_definition": {
            "name": "set_project_path",
            "description": "SMART Workflow 'Set' step (FIRST): Set the project root path for security boundaries. Call this before any other tool to ensure correct file resolution and security validation.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the project root",
                    },
                },
                "required": ["project_path"],
                "additionalProperties": false,
            },
        },
    })
}

// =====================================================================
// 五、Python 值形态助手(错误消息逐字节对齐的关键)
// =====================================================================

// `py_repr` / `py_repr_str` 的唯一实现在 crate::envelope(对 CPython 3.12
// `unicode_repr` 的精确移植,含引号选择、控制字符与非 ASCII 可打印性判定),
// 此处按需导入使用;本节仅保留其余 Python 语义助手。

/// Python 真值判定(缺键/None/空串/0/false/空容器为假)。
fn py_truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// CPython `int(str)` 的近似:十进制、可带正负号、允许数字间下划线;
/// 失败返回 `None`(任意精度与 unicode 数字不在门面分发契约内)。
fn parse_py_int(s: &str) -> Option<i64> {
    let trimmed = s.trim();
    let (negative, digits) = match trimmed.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, trimmed.strip_prefix('+').unwrap_or(trimmed)),
    };
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') {
        return None;
    }
    let mut normalized = String::with_capacity(digits.len());
    let mut previous_underscore = false;
    for ch in digits.chars() {
        if ch == '_' {
            if previous_underscore {
                return None; // 连续下划线非法
            }
            previous_underscore = true;
        } else if ch.is_ascii_digit() {
            previous_underscore = false;
            normalized.push(ch);
        } else {
            return None;
        }
    }
    normalized
        .parse::<i64>()
        .ok()
        .map(|value| if negative { -value } else { value })
}

// =====================================================================
// 六、difflib 移植(CPython difflib.SequenceMatcher / get_close_matches)
// =====================================================================

/// CPython `difflib.SequenceMatcher` 的纯 Rust 移植。
///
/// 门面分发只用到它的一个窄形态:元素为 `char`、无 junk、序列远短于 200
/// (`autojunk` 因此不可能触发,`b2j` 无需剔除流行元素)。最长公共连续匹配块
/// 递归 + `ratio()` 与 CPython 逐算法一致,包括并列时「先到先得」的平局裁决
/// (i 升序、同一 i 内 j 升序扫描,严格 `>` 才替换)。
struct SequenceMatcher {
    /// 序列 a(possibility;`get_close_matches` 里 set_seq1 的对象)。
    a: Vec<char>,
    /// 序列 b(word;`get_close_matches` 里 set_seq2 的对象)。
    b: Vec<char>,
    /// b 中每个字符的出现位置表(升序),等价 Python 的 `b2j`。
    b2j: HashMap<char, Vec<usize>>,
}

impl SequenceMatcher {
    /// 构造 `SequenceMatcher(None, a, b)`(无 junk 形态)。
    fn new(a: &str, b: &str) -> Self {
        let b: Vec<char> = b.chars().collect();
        let mut b2j: HashMap<char, Vec<usize>> = HashMap::new();
        for (index, element) in b.iter().enumerate() {
            b2j.entry(*element).or_default().push(index);
        }
        Self {
            a: a.chars().collect(),
            b,
            b2j,
        }
    }

    /// `find_longest_match(alo, ahi, blo, bhi)`:返回 `(i, j, k)`。
    ///
    /// 无 junk,故两侧的贪心扩展等价于 Python 的非 junk 扩展分支。
    fn find_longest_match(
        &self,
        alo: usize,
        ahi: usize,
        blo: usize,
        bhi: usize,
    ) -> (usize, usize, usize) {
        let (a, b) = (&self.a, &self.b);
        let mut besti = alo;
        let mut bestj = blo;
        let mut bestsize = 0usize;
        let mut j2len: HashMap<usize, usize> = HashMap::new();
        for (i, ch) in a.iter().enumerate().take(ahi).skip(alo) {
            // 逐行推进的动态规划:j2len 记录上一行以 j 结尾的匹配长度
            let mut newj2len: HashMap<usize, usize> = HashMap::new();
            if let Some(indices) = self.b2j.get(ch) {
                for &j in indices {
                    if j < blo {
                        continue;
                    }
                    if j >= bhi {
                        break;
                    }
                    let k = j2len.get(&j.wrapping_sub(1)).copied().unwrap_or(0) + 1;
                    newj2len.insert(j, k);
                    if k > bestsize {
                        // Python 的 i-k+1 可在中间步为 -1(任意精度);usize 需先加后减
                        besti = i + 1 - k;
                        bestj = j + 1 - k;
                        bestsize = k;
                    }
                }
            }
            j2len = newj2len;
        }
        // 左侧贪心扩展(Python 在同位置做非 junk 判定;无 junk 时恒真)
        while besti > alo && bestj > blo && a[besti - 1] == b[bestj - 1] {
            besti -= 1;
            bestj -= 1;
            bestsize += 1;
        }
        // 右侧贪心扩展
        while besti + bestsize < ahi
            && bestj + bestsize < bhi
            && a[besti + bestsize] == b[bestj + bestsize]
        {
            bestsize += 1;
        }
        (besti, bestj, bestsize)
    }

    /// `get_matching_blocks()`:非邻接匹配块列表(含末尾哨兵 `(la, lb, 0)`)。
    fn get_matching_blocks(&self) -> Vec<(usize, usize, usize)> {
        let (la, lb) = (self.a.len(), self.b.len());
        // 与 Python 一致用栈式队列;排序在收集之后,故弹出序不影响结果
        let mut queue = vec![(0usize, la, 0usize, lb)];
        let mut matching_blocks: Vec<(usize, usize, usize)> = Vec::new();
        while let Some((alo, ahi, blo, bhi)) = queue.pop() {
            let block @ (i, j, k) = self.find_longest_match(alo, ahi, blo, bhi);
            if k > 0 {
                matching_blocks.push(block);
                queue.push((alo, i, blo, j));
                queue.push((i + k, ahi, j + k, bhi));
            }
        }
        matching_blocks.sort_unstable();
        // 合并相邻等价块(与 Python 的 collapse 循环一致)
        let (mut i1, mut j1, mut k1) = (0usize, 0usize, 0usize);
        let mut non_adjacent: Vec<(usize, usize, usize)> = Vec::new();
        for (i2, j2, k2) in matching_blocks {
            if i1 + k1 == i2 && j1 + k1 == j2 {
                k1 += k2;
            } else {
                if k1 > 0 {
                    non_adjacent.push((i1, j1, k1));
                }
                i1 = i2;
                j1 = j2;
                k1 = k2;
            }
        }
        if k1 > 0 {
            non_adjacent.push((i1, j1, k1));
        }
        non_adjacent.push((la, lb, 0));
        non_adjacent
    }

    /// `_calculate_ratio(matches, length)`。
    fn calculate_ratio(matches: usize, length: usize) -> f64 {
        if length == 0 {
            1.0
        } else {
            2.0 * matches as f64 / length as f64
        }
    }

    /// `real_quick_ratio()`:上界 `2*min(len)/T`。
    fn real_quick_ratio(&self) -> f64 {
        Self::calculate_ratio(self.a.len().min(self.b.len()), self.a.len() + self.b.len())
    }

    /// `quick_ratio()`:多重集交集上界。
    fn quick_ratio(&self) -> f64 {
        let mut avail: HashMap<char, usize> = HashMap::new();
        for element in &self.b {
            *avail.entry(*element).or_insert(0) += 1;
        }
        let mut matches = 0usize;
        for element in &self.a {
            if let Some(count) = avail.get_mut(element)
                && *count > 0
            {
                *count -= 1;
                matches += 1;
            }
        }
        Self::calculate_ratio(matches, self.a.len() + self.b.len())
    }

    /// `ratio()` = `2M / T`(M 为匹配块总长)。
    fn ratio(&self) -> f64 {
        let matches: usize = self.get_matching_blocks().iter().map(|&(_, _, k)| k).sum();
        Self::calculate_ratio(matches, self.a.len() + self.b.len())
    }
}

/// CPython `difflib.get_close_matches(word, possibilities, n, cutoff)`。
///
/// 逐字对齐:三段比率过滤(real_quick → quick → ratio,均为 ratio 的上界,与
/// `ratio >= cutoff` 等价,但保持同序计算以防浮点细节漂移),`(ratio, x)` 升序
/// 排序后 `n == 1` 取最大者(平局时字典序更大的 x 胜出),否则取末 n 个倒序。
fn get_close_matches<'a>(
    word: &str,
    possibilities: &[&'a str],
    n: usize,
    cutoff: f64,
) -> Vec<&'a str> {
    let mut result: Vec<(f64, &'a str)> = Vec::new();
    for candidate in possibilities {
        let matcher = SequenceMatcher::new(candidate, word);
        if matcher.real_quick_ratio() >= cutoff
            && matcher.quick_ratio() >= cutoff
            && matcher.ratio() >= cutoff
        {
            result.push((matcher.ratio(), candidate));
        }
    }
    result.sort_by(|left, right| {
        left.0
            .partial_cmp(&right.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| left.1.cmp(right.1))
    });
    if n == 1 {
        // Python:n == 1 时直接取排序后最后一个(最高比率,平局取字典序最大)
        return result
            .last()
            .map(|&(_, candidate)| vec![candidate])
            .unwrap_or_default();
    }
    result
        .into_iter()
        .rev()
        .take(n)
        .map(|(_, candidate)| candidate)
        .collect()
}

// =====================================================================
// 七、F4 参数投影 / R3 符号别名 / accepted 集合
// =====================================================================

/// `_accepted_argument_names(inner)`:所选动作真正接受的调用参数名
/// (inner 属性 ∪ 门面控制键 `action` ∪ 响应层控制键 `output_format`,再加
/// R3 双向别名;排序形态)。
fn accepted_argument_names(inner: &InnerActionSpec) -> Vec<String> {
    let mut accepted: Vec<String> = inner.props.iter().map(|prop| prop.to_string()).collect();
    for control in ["action", "output_format"] {
        if !accepted.iter().any(|name| name == control) {
            accepted.push(control.to_string());
        }
    }
    if inner.props.contains(&"symbol") && !accepted.iter().any(|name| name == "function_name") {
        accepted.push("function_name".to_string());
    }
    if (inner.props.contains(&"function_name") || inner.props.contains(&"class_name"))
        && !accepted.iter().any(|name| name == "symbol")
    {
        accepted.push("symbol".to_string());
    }
    accepted.sort();
    accepted
}

/// `_invalid_arguments(inner, arguments)`:会被动作投影静默丢弃的调用参数(排序)。
fn invalid_arguments(inner: &InnerActionSpec, arguments: &Map<String, Value>) -> Vec<String> {
    let accepted = accepted_argument_names(inner);
    let mut invalid: Vec<String> = arguments
        .keys()
        .filter(|key| !accepted.iter().any(|name| name == key.as_str()))
        .cloned()
        .collect();
    invalid.sort();
    invalid
}

/// `_project_args(inner, args)`(F4 严格参数投影 + R3 归一):
/// 1. 剥门面控制键 `action`;
/// 2. R3 归一:`symbol` ↔ `function_name` 双向互补、`symbol → class_name` 单向,
///    均按 Python 真值判定「未设置」,且发生在白名单过滤**之前**;
/// 3. 按 inner `inputSchema.properties` 白名单过滤(inner 无属性时原样转发)。
fn project_args(inner: &InnerActionSpec, args: &Map<String, Value>) -> Map<String, Value> {
    let mut cleaned: Map<String, Value> = args
        .iter()
        .filter(|(key, _)| key.as_str() != "action")
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    let props = inner.props;
    if props.contains(&"symbol")
        && !py_truthy(cleaned.get("symbol"))
        && py_truthy(cleaned.get("function_name"))
        && let Some(value) = cleaned.get("function_name").cloned()
    {
        cleaned.insert("symbol".to_string(), value);
    }
    if props.contains(&"function_name")
        && !py_truthy(cleaned.get("function_name"))
        && py_truthy(cleaned.get("symbol"))
        && let Some(value) = cleaned.get("symbol").cloned()
    {
        cleaned.insert("function_name".to_string(), value);
    }
    if props.contains(&"class_name")
        && !py_truthy(cleaned.get("class_name"))
        && py_truthy(cleaned.get("symbol"))
        && let Some(value) = cleaned.get("symbol").cloned()
    {
        cleaned.insert("class_name".to_string(), value);
    }
    if props.is_empty() {
        // inner 未声明属性:无法白名单化,剥控制键后原样转发(inner 自身守卫跳过空 schema)
        return cleaned;
    }
    cleaned.retain(|key, _| props.contains(&key.as_str()));
    cleaned
}

/// `_clean_bespoke_args(args)`(F5):bespoke 闭包自持参数处理,仅剥 `action`
/// 并防御性做 R3 双向别名复制(不做 schema 投影)。
fn clean_bespoke_args(args: &Map<String, Value>) -> Map<String, Value> {
    let mut cleaned: Map<String, Value> = args
        .iter()
        .filter(|(key, _)| key.as_str() != "action")
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    if !py_truthy(cleaned.get("function_name"))
        && py_truthy(cleaned.get("symbol"))
        && let Some(value) = cleaned.get("symbol").cloned()
    {
        cleaned.insert("function_name".to_string(), value);
    }
    if !py_truthy(cleaned.get("symbol"))
        && py_truthy(cleaned.get("function_name"))
        && let Some(value) = cleaned.get("function_name").cloned()
    {
        cleaned.insert("symbol".to_string(), value);
    }
    cleaned
}

// =====================================================================
// 八、错误信封(_action_error / _argument_error / _argument_value_error)
// =====================================================================

/// `_action_error(message, suggestion)`:列出全部可用 action 的校验失败信封。
fn action_error(
    facade: &str,
    available: &[&str],
    message: &str,
    suggestion: Option<&str>,
) -> Value {
    let message = match suggestion {
        Some(suggestion) => format!("did you mean: {suggestion}? {message}"),
        None => message.to_string(),
    };
    let summary_line = format!("{facade}: {message}");
    let next_step = if let Some(suggestion) = suggestion {
        format!(
            "Did you mean action {}? Else set action to one of: {}.",
            py_repr_str(suggestion),
            available.join(", ")
        )
    } else if !available.is_empty() {
        format!("Set action to one of: {}.", available.join(", "))
    } else {
        "No actions are registered on this facade.".to_string()
    };
    json!({
        "success": false,
        "verdict": "ERROR",
        "error_type": "validation",
        "error": message,
        "facade": facade,
        "available_actions": available,
        "suggestion": suggestion,
        "summary_line": summary_line,
        "agent_summary": {
            "verdict": "ERROR",
            "summary_line": summary_line,
            "next_step": next_step,
        },
    })
}

/// `_argument_error(action, inner, invalid, supported_actions)`:动作级参数错误
/// (`INVALID_ARGUMENT` 信封,含 difflib 拼写建议)。
fn argument_error(
    facade: &str,
    action: &str,
    inner: &InnerActionSpec,
    invalid: &[String],
    supported_actions: Option<&[(&str, &[&str])]>,
) -> Value {
    let allowed = accepted_argument_names(inner);
    let allowed_refs: Vec<&str> = allowed.iter().map(String::as_str).collect();
    let mut suggestions = Map::new();
    for name in invalid {
        if let Some(supported) = supported_actions
            && supported
                .iter()
                .any(|&(parameter, _)| parameter == name.as_str())
        {
            continue;
        }
        if let Some(matched) = get_close_matches(name, &allowed_refs, 1, 0.6).first() {
            suggestions.insert(name.clone(), json!(matched));
        }
    }
    let correction = invalid
        .iter()
        .filter(|name| suggestions.contains_key(name.as_str()))
        .map(|name| {
            let matched = suggestions
                .get(name.as_str())
                .and_then(Value::as_str)
                .unwrap_or_default();
            format!("{} -> {}", py_repr_str(name), py_repr_str(matched))
        })
        .collect::<Vec<_>>()
        .join("; ");
    let mut next_step = format!(
        "Use only arguments supported by action {}: {}.",
        py_repr_str(action),
        allowed.join(", ")
    );
    if !correction.is_empty() {
        next_step = format!("Correct these arguments: {correction}. {next_step}");
    }
    if let Some(supported) = supported_actions {
        let scoped_guidance = supported
            .iter()
            .map(|(parameter, actions)| {
                format!(
                    "{} is supported by actions: {}",
                    py_repr_str(parameter),
                    actions.join(", ")
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        let scoped_prefix =
            "Remove the action-inapplicable argument or use it with its supported action.";
        next_step = format!("{scoped_prefix} {scoped_guidance}. {next_step}");
    }
    let summary_line = format!(
        "{facade}.{action}: unsupported arguments: {}",
        invalid.join(", ")
    );
    let mut response = Map::new();
    response.insert("success".to_string(), json!(false));
    response.insert("verdict".to_string(), json!("ERROR"));
    response.insert("error_type".to_string(), json!("validation"));
    response.insert("error_code".to_string(), json!("INVALID_ARGUMENT"));
    response.insert("error".to_string(), json!(summary_line));
    response.insert("facade".to_string(), json!(facade));
    response.insert("action".to_string(), json!(action));
    response.insert("invalid_arguments".to_string(), json!(invalid));
    response.insert("allowed_arguments".to_string(), json!(allowed));
    response.insert("suggestions".to_string(), Value::Object(suggestions));
    response.insert("summary_line".to_string(), json!(summary_line));
    response.insert(
        "agent_summary".to_string(),
        json!({
            "verdict": "ERROR",
            "summary_line": summary_line,
            "next_step": next_step,
        }),
    );
    if let Some(supported) = supported_actions {
        let mut supported_map = Map::new();
        for (parameter, actions) in supported {
            let mut sorted = actions.to_vec();
            sorted.sort_unstable();
            supported_map.insert(parameter.to_string(), json!(sorted));
        }
        response.insert(
            "supported_actions".to_string(),
            Value::Object(supported_map),
        );
    }
    Value::Object(response)
}

/// `_argument_value_error(action, argument, value, allowed_values)`:门面公共
/// 控制字段的值校验错误(`output_format != "json"` 等)。
fn argument_value_error(
    facade: &str,
    action: &str,
    argument: &str,
    value: &Value,
    allowed_values: &[&str],
    allowed_arguments: &[String],
) -> Value {
    let summary_line = format!(
        "{facade}.{action}: invalid value for {}: {}",
        py_repr_str(argument),
        py_repr(value)
    );
    let allowed_repr = allowed_values
        .iter()
        .map(|item| py_repr_str(item))
        .collect::<Vec<_>>()
        .join(", ");
    let next_step = format!("Set {} to one of: {allowed_repr}.", py_repr_str(argument));
    let mut invalid_values = Map::new();
    invalid_values.insert(argument.to_string(), value.clone());
    let mut allowed_values_map = Map::new();
    allowed_values_map.insert(argument.to_string(), json!(allowed_values));
    json!({
        "success": false,
        "verdict": "ERROR",
        "error_type": "validation",
        "error_code": "INVALID_ARGUMENT",
        "error": summary_line,
        "facade": facade,
        "action": action,
        "invalid_arguments": [argument],
        "invalid_values": invalid_values,
        "allowed_arguments": allowed_arguments,
        "allowed_values": allowed_values_map,
        "suggestions": {},
        "summary_line": summary_line,
        "agent_summary": {
            "verdict": "ERROR",
            "summary_line": summary_line,
            "next_step": next_step,
        },
    })
}

// =====================================================================
// 九、action=help(facade_discovery.build_help_response)
// =====================================================================

/// agent 核心工作流(`_CORE_PROFILE`,agent-core/v1 5 步)。
fn core_profile() -> Value {
    json!({
        "version": "agent-core/v1",
        "steps": [
            {"position": 1, "facade": "search", "action": "symbol"},
            {"position": 2, "facade": "structure", "action": "outline"},
            {"position": 3, "facade": "nav", "action": "pulse"},
            {"position": 4, "facade": "edit", "action": "impact"},
            {"position": 5, "facade": "edit", "action": "verify"},
        ],
    })
}

/// `_alias_target(name, properties)`:facade 投影实际支持的必填参数别名。
fn alias_target(name: &str, properties: &Map<String, Value>) -> Option<&'static str> {
    if name == "symbol" && properties.contains_key("symbol") {
        return Some("function_name");
    }
    if (name == "function_name" || name == "class_name") && properties.contains_key(name) {
        return Some("symbol");
    }
    None
}

/// `_add_alias_property(properties, target, alias)`:把 facade 接受的别名补入
/// 可执行 schema(深拷贝目标 spec,description 追加后缀)。
fn add_alias_property(properties: &mut Map<String, Value>, target: &str, alias: &str) {
    let Some(target_spec) = properties.get(target) else {
        return;
    };
    if properties.contains_key(alias) {
        return;
    }
    let mut alias_schema = target_spec.clone();
    let suffix = format!("Facade alias for {target}.");
    let description = alias_schema.get("description").and_then(Value::as_str);
    let merged = match description {
        Some(description) => format!("{description} {suffix}"),
        None => suffix,
    };
    if let Some(schema) = alias_schema.as_object_mut() {
        schema.insert("description".to_string(), json!(merged));
    }
    properties.insert(alias.to_string(), alias_schema);
}

/// `build_action_schema(action, inner)`(`_facade_schema` 变换):
/// inner schema 副本上补 `action` 选择器(const)、`output_format` JSON 输出
/// schema、R3 别名属性;required 前插 `action`,别名必填转 `allOf` anyOf 约束;
/// `additionalProperties` 收紧为 false。
fn build_action_schema(action: &str, inner: &InnerActionSpec) -> Option<Value> {
    if inner.schema_json.is_empty() {
        return None;
    }
    let mut schema = serde_json::from_str::<Value>(inner.schema_json).ok()?;
    // `_inner_input_schema` 的形状校验:type=object 且 properties 为对象
    if schema.get("type").and_then(Value::as_str) != Some("object") {
        return None;
    }
    if !schema.get("properties").is_some_and(Value::is_object) {
        return None;
    }
    let obj = schema.as_object_mut()?;
    // 以下两处借用均以上文的形状校验为前提;用 `?` 而非 expect,保证全程不 panic
    let properties = obj.get_mut("properties").and_then(Value::as_object_mut)?;
    properties.insert(
        "action".to_string(),
        json!({
            "type": "string",
            "const": action,
            "description": "Facade action selector.",
        }),
    );
    properties.insert(
        "output_format".to_string(),
        json!({
            "type": "string",
            "enum": ["json"],
            "default": "json",
            "description": "Output format: JSON.",
        }),
    );
    add_alias_property(properties, "symbol", "function_name");
    add_alias_property(properties, "function_name", "symbol");
    add_alias_property(properties, "class_name", "symbol");
    // required 处理:别名必填拆成 anyOf 约束,其余保留
    let original_required: Vec<String> = obj
        .get("required")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let properties_ref = obj.get("properties").and_then(Value::as_object)?;
    let mut required: Vec<String> = Vec::new();
    let mut alias_constraints: Vec<Value> = Vec::new();
    let mut seen_alias_sets: Vec<(String, String)> = Vec::new();
    for name in &original_required {
        let Some(alias) = alias_target(name, properties_ref) else {
            required.push(name.clone());
            continue;
        };
        let mut alias_pair = [name.as_str(), alias];
        alias_pair.sort_unstable();
        let alias_set = (alias_pair[0].to_string(), alias_pair[1].to_string());
        if seen_alias_sets.contains(&alias_set) {
            continue;
        }
        seen_alias_sets.push(alias_set);
        alias_constraints.push(json!({
            "anyOf": [{"required": [name]}, {"required": [alias]}],
        }));
    }
    let mut new_required = vec!["action".to_string()];
    new_required.extend(required);
    obj.insert("required".to_string(), json!(new_required));
    if !alias_constraints.is_empty() {
        let mut all_of: Vec<Value> = obj
            .get("allOf")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        all_of.extend(alias_constraints);
        obj.insert("allOf".to_string(), json!(all_of));
    }
    obj.insert("additionalProperties".to_string(), json!(false));
    Some(schema)
}

/// `_error_response`(facade_discovery):help 发现路径的稳定可恢复错误信封。
fn help_error_response(
    facade: &str,
    target_action: &Value,
    code: &str,
    message: &str,
    available: &[&str],
) -> Value {
    let next_step = if !available.is_empty() {
        format!("Set target_action to one of: {}.", available.join(", "))
    } else {
        "No business actions are registered on this facade.".to_string()
    };
    let summary_line = format!("{facade}.help: {message}");
    json!({
        "success": false,
        "verdict": "ERROR",
        "error_type": "validation",
        "error_code": code,
        "error": message,
        "facade": facade,
        "action": "help",
        "target_action": target_action,
        "available_actions": available,
        "summary_line": summary_line,
        "agent_summary": {
            "verdict": "ERROR",
            "summary_line": summary_line,
            "next_step": next_step,
        },
    })
}

/// `build_help_response(facade_name, ...)`:帮助摘要,或指定 target action 的
/// 机器可读调用 schema。逐分支复刻 facade_discovery.py(含非法 help 参数、
/// output_format 值、target_action 类型/枚举、bespoke 无 schema 等错误路径)。
fn build_help_response(
    facade: &str,
    description: &str,
    available: &[&str],
    actions: &[InnerActionSpec],
    bespoke_actions: &[&str],
    arguments: &Map<String, Value>,
) -> Value {
    // 1. help 只接受 action / output_format / target_action 三个参数
    let allowed_help_arguments = ["action", "output_format", "target_action"];
    let mut invalid_arguments: Vec<&str> = arguments
        .keys()
        .map(String::as_str)
        .filter(|key| !allowed_help_arguments.contains(key))
        .collect();
    invalid_arguments.sort_unstable();
    invalid_arguments.dedup();
    if !invalid_arguments.is_empty() {
        let mut response = help_error_response(
            facade,
            arguments.get("target_action").unwrap_or(&Value::Null),
            "INVALID_ARGUMENT",
            &format!(
                "unsupported help arguments: {}",
                invalid_arguments.join(", ")
            ),
            available,
        );
        if let Some(obj) = response.as_object_mut() {
            obj.insert("invalid_arguments".to_string(), json!(invalid_arguments));
            obj.insert(
                "allowed_arguments".to_string(),
                json!(allowed_help_arguments),
            );
        }
        return response;
    }
    // 2. output_format 只允许 json(缺省视为 json)
    if let Some(value) = arguments.get("output_format")
        && value.as_str() != Some("json")
    {
        let mut response = help_error_response(
            facade,
            arguments.get("target_action").unwrap_or(&Value::Null),
            "INVALID_ARGUMENT",
            &format!("invalid output_format: {}", py_repr(value)),
            available,
        );
        if let Some(obj) = response.as_object_mut() {
            obj.insert("invalid_arguments".to_string(), json!(["output_format"]));
            obj.insert(
                "invalid_values".to_string(),
                json!({ "output_format": value }),
            );
            obj.insert(
                "allowed_values".to_string(),
                json!({ "output_format": ["json"] }),
            );
        }
        return response;
    }
    // 3. target_action 类型与枚举校验
    let target_action = arguments
        .get("target_action")
        .cloned()
        .unwrap_or(Value::Null);
    let target_str = target_action.as_str();
    if !target_action.is_null() && target_str.is_none() {
        return help_error_response(
            facade,
            &target_action,
            "INVALID_ARGUMENT",
            "target_action must be a string",
            available,
        );
    }
    if let Some(target) = target_str
        && !available.contains(&target)
    {
        return help_error_response(
            facade,
            &target_action,
            "UNKNOWN_ACTION",
            &format!("unknown target_action {}", py_repr_str(target)),
            available,
        );
    }
    // 4. bespoke 路由无机器可读 schema(本单元未登记任何 bespoke schema;
    //    Python 侧 nav 的 callers/callees/context 有登记,待单元 3 随 inner 移植)
    if let Some(target) = target_str
        && bespoke_actions.contains(&target)
    {
        let mut response = help_error_response(
            facade,
            &target_action,
            "ACTION_SCHEMA_UNAVAILABLE",
            &format!(
                "action {} uses a bespoke route without a machine-readable schema",
                py_repr_str(target)
            ),
            available,
        );
        if let Some(obj) = response.as_object_mut() {
            obj.insert("schema_status".to_string(), json!("unavailable"));
        }
        return response;
    }
    // 5. 从真实 inner schema 生成精确调用契约
    let mut action_schema: Option<Value> = None;
    if let Some(target) = target_str
        && let Some(inner) = actions.iter().find(|action| action.name == target)
    {
        action_schema = build_action_schema(target, inner);
        if action_schema.is_none() {
            let mut response = help_error_response(
                facade,
                &target_action,
                "ACTION_SCHEMA_UNAVAILABLE",
                &format!(
                    "action {} has no valid object input schema",
                    py_repr_str(target)
                ),
                available,
            );
            if let Some(obj) = response.as_object_mut() {
                obj.insert("schema_status".to_string(), json!("unavailable"));
            }
            return response;
        }
    }
    // 6. 成功组装
    let schema_status = if action_schema.is_some() {
        "available"
    } else {
        "not_requested"
    };
    let (summary_line, next_step) = match target_str {
        Some(target) => (
            format!("{facade}.{target}: action schema available"),
            format!("Call {facade} with arguments matching action_schema."),
        ),
        None => (
            format!("{facade}: {} actions available", available.len()),
            "Set target_action to one of actions to fetch its exact input schema.".to_string(),
        ),
    };
    let mut response = Map::new();
    response.insert("success".to_string(), json!(true));
    response.insert("verdict".to_string(), json!("INFO"));
    response.insert("facade".to_string(), json!(facade));
    response.insert("action".to_string(), json!("help"));
    response.insert("target_action".to_string(), target_action.clone());
    response.insert("actions".to_string(), json!(available));
    response.insert("schema_status".to_string(), json!(schema_status));
    response.insert(
        "schema_request".to_string(),
        json!({"action": "help", "target_action": "<action>"}),
    );
    response.insert("core_profile".to_string(), core_profile());
    response.insert("summary_line".to_string(), json!(summary_line));
    response.insert(
        "agent_summary".to_string(),
        json!({
            "verdict": "INFO",
            "summary_line": summary_line,
            "next_step": next_step,
        }),
    );
    response.insert("hint".to_string(), json!(next_step));
    if target_str.is_none() {
        response.insert("description".to_string(), json!(description));
    }
    if let Some(schema) = action_schema {
        response.insert("action_schema".to_string(), schema);
    }
    Value::Object(response)
}

// =====================================================================
// 十、bespoke 路由(F5)与 structure 门面前置校验
// =====================================================================

/// `structure_facade._read_route` 的 `_as_int` 等价校验:
/// 行/列边界必须是整数(None/bool 原样放行;整数浮点收敛;分数、无法解析的
/// 字符串与其他类型等价 Python `ValueError`)。
fn as_int_violation(value: Option<&Value>) -> Option<String> {
    let value = value?;
    match value {
        Value::Null | Value::Bool(_) => None,
        Value::Number(number) => {
            if number.is_i64() || number.is_u64() {
                None
            } else {
                let float = number.as_f64().unwrap_or(f64::NAN);
                if float.fract() == 0.0 {
                    None
                } else {
                    Some(format!(
                        "read action: line/column bounds must be integers, got {}",
                        py_repr(value)
                    ))
                }
            }
        }
        Value::String(text) => {
            if parse_py_int(text).is_some() {
                None
            } else {
                Some(format!(
                    "read action: line/column bounds must be integers, got {}",
                    py_repr(value)
                ))
            }
        }
        _ => Some(format!(
            "read action: line/column bounds must be integers, got {}",
            py_repr(value)
        )),
    }
}

/// `structure.read` bespoke 路由的执行前校验(单/批整形):
/// - `requests` 在场且非 null → 批量模式,由 ReadPartialTool 自行分发;
/// - 否则要求 `file_path` + `start_line` 在场,且四个行/列边界可收敛为整数。
fn validate_structure_read(cleaned: &Map<String, Value>) -> Result<(), String> {
    if cleaned
        .get("requests")
        .is_some_and(|value| !value.is_null())
    {
        return Ok(());
    }
    if !cleaned.contains_key("file_path") || !cleaned.contains_key("start_line") {
        return Err("read action requires file_path and start_line".to_string());
    }
    for key in ["start_line", "end_line", "start_column", "end_column"] {
        if let Some(message) = as_int_violation(cleaned.get(key)) {
            return Err(message);
        }
    }
    Ok(())
}

/// F5 bespoke 路由分发:参数已经 `_clean_bespoke_args` 清洗。
///
/// 本单元只落地会在执行前触发的参数校验(`structure.read` 的行/列边界、
/// `structure.signatures` 的 file_path 前置检查);等价 `ValueError` 一律以
/// `build_agent_friendly_error` 失败信封返回(参数校验失败不 panic)。校验通过
/// 后,尚未接入执行引擎的 pending 动作会到达 `todo!()`(panic),由单元 3 实现
/// 真实执行体。
fn execute_bespoke(
    facade: &str,
    action: &str,
    cleaned: &Map<String, Value>,
    arguments: &Value,
) -> Value {
    if facade == "structure" {
        let violation = match action {
            "read" => validate_structure_read(cleaned).err(),
            "signatures" => {
                if cleaned.contains_key("file_path") {
                    None
                } else {
                    Some("signatures action requires file_path".to_string())
                }
            }
            _ => None,
        };
        if let Some(message) = violation {
            return crate::envelope::build_agent_friendly_error(
                "structure",
                &format!("ValueError: {message}"),
                "ValueError",
                Some(arguments),
            );
        }
    }
    todo!("Stage 2-3: facade action execution requires Unit 3 python_plugin / execution engine")
}

// =====================================================================
// 十一、主分发入口(dispatch_facade / dispatch_legacy)
// =====================================================================

/// `_StrictEditFacade.execute` 的三段前置拒绝(edit 门面专属,先于 7 步分发序):
/// 1. `release_snapshot` 只接受 action / diff_snapshot_id / route_lease_id / output_format;
/// 2. `plan_rename` 拒绝一切 apply 形参(预览专用,RFC-0027 §L8);
/// 3. `classify` / `ast_diff` 携带真值 diff_snapshot_id 时的附加参数白名单。
///
/// Python 侧在分发前 raise `ValueError`;Rust 侧等价消息交由调用方包装为失败信封。
fn strict_edit_precheck(arguments: &Map<String, Value>) -> Result<(), String> {
    match arguments.get("action").and_then(Value::as_str) {
        Some("release_snapshot") => {
            let allowed = [
                "action",
                "diff_snapshot_id",
                "route_lease_id",
                "output_format",
            ];
            if arguments.keys().any(|key| !allowed.contains(&key.as_str())) {
                return Err("DIFF_SNAPSHOT_CONFLICTING_ARGUMENTS".to_string());
            }
        }
        Some("plan_rename") => {
            // `_APPLY_LIKE_PARAMS`:mode/dry_run/apply/write/force
            let apply_like_params = ["mode", "dry_run", "apply", "write", "force"];
            let mut smuggled: Vec<&str> = arguments
                .keys()
                .map(String::as_str)
                .filter(|key| apply_like_params.contains(key))
                .collect();
            if !smuggled.is_empty() {
                smuggled.sort_unstable();
                // 消息中的列表是 Python repr 形态(单引号)
                let listed = format!(
                    "[{}]",
                    smuggled
                        .iter()
                        .map(|key| py_repr_str(key))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                return Err(format!(
                    "PLAN_RENAME_IS_PREVIEW_ONLY: {listed} not accepted; plan_rename never writes. \
                    Apply is not exposed on this surface."
                ));
            }
        }
        Some("classify") | Some("ast_diff") if py_truthy(arguments.get("diff_snapshot_id")) => {
            let allowed = [
                "action",
                "access_mode",
                "diff_snapshot_id",
                "file_path",
                "language",
                "include_node_bodies",
                "include_ast_nodes",
                "hunk_cap",
                "output_format",
            ];
            if arguments.keys().any(|key| !allowed.contains(&key.as_str())) {
                return Err("DIFF_SNAPSHOT_CONFLICTING_ARGUMENTS".to_string());
            }
        }
        _ => {}
    }
    Ok(())
}

/// `FacadeTool.execute` 的 facade 主分发入口。
///
/// 7 步分发序(SPEC §2.2,顺序不可变):
/// 0. (edit 专属)`_StrictEditFacade` 前置拒绝 → 等价 ValueError 失败信封;
/// 1. `action` 缺失/非字符串 → `_action_error`;
/// 2. `action == "help"` → `build_help_response`;
/// 3. 已知动作的 `output_format != "json"` → `_argument_value_error`;
/// 4. `action_scoped_params` 越界参数 → `_argument_error` / `_action_error`;
/// 5. bespoke 路由(F5):剥控制键 + R3 别名后交闭包(返回值原样透传);
/// 6. inner 路由:`_invalid_arguments` 非空 → `_argument_error`;否则 F4 投影
///    (剥 `action` → R3 归一 → inner 白名单)后执行;
/// 7. 未知 action → difflib 拼写建议 + `_action_error`。
///
/// 返回值始终是 envelope(错误也不抛异常,直接返回错误信封)。
/// 对照 fixture `facade_dispatch.json` 全部 15 个 case。
pub fn dispatch_facade(
    facade: &str,
    arguments: &Value,
    // `project_root` 留给单元 3 执行体(索引 / AST cache 需以项目根定位);
    // 本单元分发序(校验/投影/帮助/错误信封)尚不消费它,故在参数粒度
    // (最小范围)显式豁免 unused_variables。
    #[allow(unused_variables)] project_root: &str,
) -> Value {
    // 未知名门面按「空门面」处理(available 为空时的信封文案与 FacadeTool 一致)
    let spec = facade_spec(facade);
    let available: Vec<&str> = spec.map(available_actions).unwrap_or_default();
    let args = arguments.as_object().cloned().unwrap_or_default();

    // 0. edit 门面的 _StrictEditFacade 前置拒绝(先于全部 7 步,与 Python 子类重写一致)
    if facade == "edit"
        && let Err(message) = strict_edit_precheck(&args)
    {
        return crate::envelope::build_agent_friendly_error(
            "edit",
            &format!("ValueError: {message}"),
            "ValueError",
            Some(arguments),
        );
    }

    // 1. action 校验:缺失、空串或非字符串一律按缺参报错(Python `not action or not isinstance`)
    let action = match args.get("action") {
        Some(Value::String(action)) if !action.is_empty() => action.clone(),
        _ => {
            return action_error(
                facade,
                &available,
                "missing required parameter 'action'",
                None,
            );
        }
    };

    // 2. 渐进发现入口:无 target 返回精简工作流 + 完整描述;指定时返回精确 schema
    if action == "help" {
        return build_help_response(
            facade,
            spec.map(|spec| spec.description).unwrap_or(""),
            &available,
            spec.map(|spec| spec.actions).unwrap_or(&[]),
            spec.map(|spec| spec.bespoke_actions).unwrap_or(&[]),
            &args,
        );
    }

    let in_action_map =
        spec.is_some_and(|spec| spec.actions.iter().any(|inner| inner.name == action));
    let in_bespoke_map = spec.is_some_and(|spec| spec.bespoke_actions.contains(&action.as_str()));

    // 3. 已知动作的 output_format 值校验(唯一合法值 json)
    if (in_action_map || in_bespoke_map) && args.contains_key("output_format") {
        let value = &args["output_format"];
        if value.as_str() != Some("json") {
            let allowed_arguments: Vec<String> = if let Some(inner) =
                spec.and_then(|spec| spec.actions.iter().find(|inner| inner.name == action))
            {
                accepted_argument_names(inner)
            } else {
                // bespoke 动作回退到公共 schema 属性集
                spec.map(|spec| {
                    spec.public_props
                        .iter()
                        .map(|prop| prop.to_string())
                        .collect()
                })
                .unwrap_or_default()
            };
            return argument_value_error(
                facade,
                &action,
                "output_format",
                value,
                &["json"],
                &allowed_arguments,
            );
        }
    }

    // 4. action-scoped 参数:出现在不允许该参数的 action 上 → 显式报错
    let scoped_invalid: Vec<(&str, Vec<&str>)> = spec
        .map(|spec| {
            spec.scoped_params
                .iter()
                .filter(|(parameter, allowed)| {
                    args.contains_key(*parameter) && !allowed.contains(&action.as_str())
                })
                .map(|(parameter, allowed)| {
                    let mut sorted = allowed.to_vec();
                    sorted.sort_unstable();
                    (*parameter, sorted)
                })
                .collect()
        })
        .unwrap_or_default();
    if !scoped_invalid.is_empty() {
        if let Some(inner) =
            spec.and_then(|spec| spec.actions.iter().find(|inner| inner.name == action))
        {
            let mut invalid: Vec<&str> = scoped_invalid
                .iter()
                .map(|(parameter, _)| *parameter)
                .collect();
            invalid.sort_unstable();
            let invalid_owned: Vec<String> = invalid
                .iter()
                .map(|parameter| parameter.to_string())
                .collect();
            let supported: Vec<(&str, &[&str])> = scoped_invalid
                .iter()
                .map(|(parameter, allowed)| (*parameter, allowed.as_slice()))
                .collect();
            return argument_error(facade, &action, inner, &invalid_owned, Some(&supported));
        }
        // bespoke 动作:退化为 action 级错误(参数适用于哪些 action)
        let mut sorted_parameters: Vec<&str> = scoped_invalid
            .iter()
            .map(|(parameter, _)| *parameter)
            .collect();
        sorted_parameters.sort_unstable();
        let parameter = sorted_parameters[0];
        let allowed = scoped_invalid
            .iter()
            .find(|(name, _)| *name == parameter)
            .map(|(_, allowed)| allowed.join(", "))
            .unwrap_or_default();
        return action_error(
            facade,
            &available,
            &format!(
                "parameter {} applies only to action(s): {allowed}",
                py_repr_str(parameter)
            ),
            None,
        );
    }

    // 5. F5 bespoke 路由:优先于 inner,绕过 schema 投影;返回值原样透传
    if in_bespoke_map {
        let cleaned = clean_bespoke_args(&args);
        return execute_bespoke(facade, &action, &cleaned, arguments);
    }

    // 6. inner 路由:先揪出会被投影静默丢弃的参数,再投影执行
    if let Some(inner) =
        spec.and_then(|spec| spec.actions.iter().find(|inner| inner.name == action))
    {
        let invalid = invalid_arguments(inner, &args);
        if !invalid.is_empty() {
            return argument_error(facade, &action, inner, &invalid, None);
        }
        // `projected`(F4 投影后的参数)留给单元 3 执行体消费;本单元到此为止,
        // 故在语句粒度(最小范围)显式豁免 unused_variables。
        #[allow(unused_variables)]
        let projected = project_args(inner, &args);
        // RFC-0027 L6.1 answer-cache 与计时窗口同在门面 seam;缓存/执行体属单元 3,
        // 本单元到此为止(成功路径的信封黄金对照见 facade_dispatch.json)。
        todo!("Stage 2-3: facade action execution requires Unit 3 python_plugin / execution engine")
    }

    // 7. 未知 action:difflib 拼写建议(n=1, cutoff=0.6)+ 可用 action 全列表
    let valid = if available.is_empty() {
        "(none registered)".to_string()
    } else {
        available.join(", ")
    };
    let suggestion = get_close_matches(&action, &available, 1, 0.6)
        .into_iter()
        .next();
    action_error(
        facade,
        &available,
        &format!(
            "unknown action {}; valid actions are: {valid}",
            py_repr_str(&action)
        ),
        suggestion,
    )
}

/// legacy 工具名兼容分发(`legacy_shim.dispatch_legacy`):先 `legacy_to_facade`
/// 查表,注入 `action`(及 `codegraph_call_graph` 的 `scope="graph"`,R4)后
/// 复用 facade 分发,最后给 dict 结果附 `deprecation` 块。
///
/// 查表失败返回 `Err(错误消息)`(调用方包装为错误信封)。
pub fn dispatch_legacy(
    old_name: &str,
    arguments: &Value,
    project_root: &str,
) -> Result<Value, String> {
    let Some((facade, action)) = legacy_to_facade(old_name) else {
        // Python 侧为 KeyError(name);此处返回带上下文的消息供调用方包装
        return Err(format!(
            "unknown legacy tool name {}: not present in LEGACY_TOOL_MAP",
            py_repr_str(old_name)
        ));
    };
    let Some(mut forwarded) = arguments.as_object().cloned() else {
        return Err(format!(
            "legacy dispatch for {} requires a JSON object argument",
            py_repr_str(old_name)
        ));
    };
    forwarded.insert("action".to_string(), json!(action));
    // R4:codegraph_call_graph 的历史行为是全量 call-graph,经 nav.callers scope=graph 到达
    if old_name == "codegraph_call_graph" {
        forwarded.insert("scope".to_string(), json!("graph"));
    }
    let result = dispatch_facade(facade, &Value::Object(forwarded), project_root);
    // dict 结果附 deprecation 双通道之二(信封内联);非 dict 原样转发
    if let Some(obj) = result.as_object() {
        let mut annotated = obj.clone();
        annotated.insert(
            "deprecation".to_string(),
            json!({
                "deprecated": true,
                "old_name": old_name,
                "facade": facade,
                "action": action,
                "message": format!(
                    "'{old_name}' is deprecated; call '{facade}' with action='{action}'. \
                    The legacy name works for one release cycle."
                ),
            }),
        );
        return Ok(Value::Object(annotated));
    }
    Ok(result)
}
