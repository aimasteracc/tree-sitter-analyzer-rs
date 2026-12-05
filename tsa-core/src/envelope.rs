//! JSON envelope 契约(SPEC §2.1(a))。
//!
//! 对照 Python 侧来源:
//! - `mcp/tools/tool_response.py`(`CANONICAL_VERDICTS`、`ENVELOPE_RULES`、`validate_tool_response`、`envelope_violations`)
//! - `mcp/tools/_response_builder.py`(工厂函数族、`InvalidVerdictError`)
//! - `mcp/server_utils/error_recovery.py`(错误信封规范化、K12 路径归一化、M14 language 回显)
//! - `tests/unit/cli/test_cli_envelope_contract.py` 的 `_CLI_ENVELOPE_KEYS`(CLI 4 键信封)
//!
//! 黄金对照物:`fixtures/envelope/*.json` 与 `fixtures/cli/cli_outputs.json`。
//! Stage 2-3:除 `cli_structure_json`(依赖 Unit 3 的 python_plugin AST 抽取)外全部实装;
//! 键序、错误消息、类型名称与 reason 码闭集均与 Python v3.1.2 逐字节对齐。

use serde_json::{Map, Value, json};
use std::cmp::Ordering;

// ---------- 常量表(与 Python v3.1.2 逐字一致) ----------

/// 8 个 canonical verdict,顺序即 Python 侧 `sorted(CANONICAL_VERDICTS)`。
const CANONICAL_VERDICTS_SORTED: [&str; 8] = [
    "CAUTION",
    "ERROR",
    "INFO",
    "NOT_FOUND",
    "REVIEW",
    "SAFE",
    "UNSAFE",
    "WARN",
];

/// `success=False` 时允许的有效 verdict(`FAILURE_VERDICTS`,排序形态)。
const FAILURE_VERDICTS: [&str; 2] = ["ERROR", "NOT_FOUND"];

/// `completeness` 合法状态(`COMPLETENESS_STATUSES`,排序形态)。
const COMPLETENESS_STATUSES: [&str; 3] = ["complete", "incomplete", "unknown"];

/// truncation 计数对(`TRUNCATION_COUNT_PAIRS`,顺序即声明序)。
const TRUNCATION_COUNT_PAIRS: [(&str, &str); 3] = [
    ("total_count", "returned_count"),
    ("total_matches", "returned_matches"),
    ("caller_count", "callers_listed"),
];

/// 必须为 bool 的 truncation 类标志(`_TRUNCATION_FLAGS`)。
const TRUNCATION_FLAGS: [&str; 2] = ["truncated", "skipped_files_truncated"];

/// 错误身份字段优先序(`_IDENTIFIER_FIELDS`):file_path → symbol → query → roots[0] → mode。
const IDENTIFIER_FIELDS: [&str; 5] = ["file_path", "symbol", "query", "roots", "mode"];

/// K12 路径回显归一化的键(`_FILE_PATH_ECHO_KEYS`)。
const FILE_PATH_ECHO_KEYS: [&str; 2] = ["file_path", "source_file"];

/// summary_line 兜底后缀视为 success 类的 verdict(`_SUCCESS_LIKE_VERDICTS`)。
const SUCCESS_LIKE_VERDICTS: [&str; 4] = ["INFO", "SAFE", "OK", "SUCCESS"];

/// 错误恢复子串规则(15 条,`_ERROR_RECOVERY_HINTS`;按序首中即停,消息已 lower)。
const ERROR_RECOVERY_HINTS: &[(&str, &str, &str, &str)] = &[
    (
        "not found",
        "file_not_found",
        "The file does not exist at the given path. Verify it with the host agent's live file-search capability. Rebuild the index before using structure action=sitemap for indexed source structure.",
        "",
    ),
    (
        "no such file",
        "file_not_found",
        "The file does not exist at the given path. Verify it with the host agent's live file-search capability. Rebuild the index before using structure action=sitemap for indexed source structure.",
        "",
    ),
    (
        "unsupported language",
        "language_unsupported",
        "The file extension is not recognized. Check supported languages with --show-supported-languages.",
        "",
    ),
    (
        "project root",
        "project_not_set",
        "Project root has not been set. Call set_project_path first.",
        "set_project_path",
    ),
    (
        "outside project boundary",
        "security_violation",
        "The file is outside the project boundary. Use a path relative to the project root.",
        "",
    ),
    (
        // #668:blast_radius 的 "function_names is required ..." 消息含 "required",
        //必须排在通用 required 规则前,否则丢失 file-level xref 指引。
        "blast_radius mode",
        "validation",
        "blast_radius needs function_names (a list of function names). For file-level dependents, use nav action=xref mode=file instead.",
        "nav action=xref mode=file",
    ),
    (
        "required",
        "validation",
        "A required parameter is missing. Check the tool schema and provide all required fields.",
        "",
    ),
    (
        "must be",
        "validation",
        "A parameter has an invalid value. Check the tool schema for valid options.",
        "",
    ),
    (
        // invalid_enum_error() 格式(#449):"Invalid <param>: '<got>'. Valid values: a, b, c"
        "valid values:",
        "validation",
        "A parameter has an invalid value. The error message lists the valid values — pick one and retry.",
        "",
    ),
    (
        "memory",
        "resource_exhausted",
        "The operation ran out of memory. Try analyzing a smaller scope or use suppress_output=true.",
        "",
    ),
    (
        "timed out",
        "timeout",
        "The operation timed out. Try reducing the scope (limit, max_count) or targeting a specific file.",
        "",
    ),
    (
        "regex parse error",
        "subprocess",
        "The regex pattern is invalid. Use a valid pattern or pass `glob=True` to match literal globs.",
        "",
    ),
    (
        // 需要 AST cache 的工具在建索引前报 "AST cache is empty";对策就是建索引。
        "cache is empty",
        "index_not_ready",
        "The index has not been built. Run index action=auto, then retry.",
        "index",
    ),
    (
        // 查询/选择器语言(hyphae、TQL、UQL)以 "... syntax error: ..." 报格式错;那是调用方的输入。
        "syntax error",
        "validation",
        "The query or selector could not be parsed. Fix its syntax and retry.",
        "",
    ),
    (
        "permission denied",
        "permission_denied",
        "Permission denied. Check file ownership and that the path is under project_root.",
        "",
    ),
];

/// 异常类名 → 机器可读 error_type 的回退表(`_EXC_CLASS_TO_TYPE`);未列出者兜底 `internal`。
const EXC_CLASS_TO_TYPE: &[(&str, &str)] = &[
    ("FileNotFoundError", "file_not_found"),
    ("NotADirectoryError", "file_not_found"),
    ("IsADirectoryError", "validation"),
    ("PermissionError", "permission_denied"),
    ("ValueError", "validation"),
    ("TypeError", "validation"),
    ("KeyError", "validation"),
    ("IndexError", "validation"),
    ("TimeoutError", "timeout"),
    ("AnalysisError", "internal"),
    ("MCPError", "internal"),
    ("RuntimeError", "internal"),
    ("OSError", "internal"),
    ("AttributeError", "internal"),
];

/// known completeness reason 闭集(42 个;Python 侧 `COMPLETENESS_REASONS | UQL_REASONS |
/// INDEX_COMPLETENESS_REASONS` 的排序形态)。排序以启用二分查找。
const KNOWN_COMPLETENESS_REASONS: &[&str] = &[
    "ACCESSOR_NOT_CALL_EDGES",
    "ACCESSOR_UNCHECKED",
    "CALLEES_COVERAGE_UNREPORTED",
    "CALLEE_UNRESOLVED",
    "CURSOR_GENERATION_UNVERIFIED",
    "DECORATOR_MAY_REGISTER",
    "EMPTY_EVIDENCE_BASE",
    "INDEX_BUILD_IN_PROGRESS",
    "INDEX_NOT_CERTIFIED",
    "INDEX_SCOPE_INCOMPLETE",
    "INDEX_SNAPSHOT_UNAVAILABLE",
    "MEMBERSHIP_UNKNOWN",
    "MISSING_INDEX",
    "NAME_ONLY_INBOUND",
    "NAME_ONLY_INBOUND_UNCHECKED",
    "NON_CALL_REFERENCES",
    "NON_CALL_REFERENCES_UNCHECKED",
    "PRODUCER_COVERAGE_MISSING",
    "PROJECT_ROOT_MISSING",
    "QUERY_NOT_EXECUTED",
    "RELATION_DEPTH_LIMIT",
    "RELATION_ERROR",
    "RELATION_LIMIT",
    "RELATION_NODE_BUDGET",
    "SELECTOR_PREDICATE_UNPROVEN",
    "SELECT_CAP_REACHED",
    "SOURCE_INDEX_MISMATCH",
    "SOURCE_RECHECK_DEADLINE",
    "SOURCE_SCOPE_UNKNOWN",
    "SYMBOL_DEFINITION_UNCHECKED",
    "SYMBOL_IN_EXCLUDED_FILE",
    "SYMBOL_NOT_DEFINED",
    "TEST_HELPER_DEPTH",
    "UNATTRIBUTED_CALL_SITES",
    "UNATTRIBUTED_CALL_SITES_UNCHECKED",
    "UNINDEXED_SOURCE_FILES",
    "UNINDEXED_SOURCE_UNCHECKED",
    "UNRESOLVED_INBOUND",
    "UNRESOLVED_INBOUND_UNCHECKED",
    "UNRESOLVED_IN_DECLARING_FILE",
    "UPSTREAM_INCOMPLETE",
    "UPSTREAM_UNKNOWN",
];

// ---------- 类型定义 ----------

/// canonical verdict 枚举(8 个,SPEC §2.1;与 Python 侧两处 `CANONICAL_VERDICTS` frozenset 一致)。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CanonicalVerdict {
    /// SAFE
    Safe,
    /// REVIEW
    Review,
    /// CAUTION
    Caution,
    /// UNSAFE
    Unsafe,
    /// INFO
    Info,
    /// WARN
    Warn,
    /// ERROR
    Error,
    /// NOT_FOUND
    NotFound,
}

impl CanonicalVerdict {
    /// 序列化用的规范字符串(与 fixture `canonical_verdicts` 逐字一致)。
    pub fn as_str(&self) -> &'static str {
        match self {
            CanonicalVerdict::Safe => "SAFE",
            CanonicalVerdict::Review => "REVIEW",
            CanonicalVerdict::Caution => "CAUTION",
            CanonicalVerdict::Unsafe => "UNSAFE",
            CanonicalVerdict::Info => "INFO",
            CanonicalVerdict::Warn => "WARN",
            CanonicalVerdict::Error => "ERROR",
            CanonicalVerdict::NotFound => "NOT_FOUND",
        }
    }
}

/// `build_response` 收到非 canonical verdict 时返回的错误。
///
/// 对应 Python 侧 `InvalidVerdictError(ValueError)`:`message` 必须与 fixture
/// `response_builder_invalid.json` 逐字一致(含非法值与 `sorted(CANONICAL_VERDICTS)`)。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct InvalidVerdictError {
    /// 非法的 verdict 原值
    pub verdict: String,
    /// 完整错误消息(格式见 fixture,例:`verdict='OK' not in canonical set [...]. Use build_error() ...`)
    pub message: String,
}

/// 一条 envelope 违规(与 fixture 中 `[rule, message]` 二元组对应)。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeViolation {
    /// 违规规则名(必须来自 `ENVELOPE_RULES` 闭集,如 `failure-verdict`)
    pub rule: String,
    /// 人类可读的违规说明
    pub message: String,
}

impl EnvelopeViolation {
    /// 转为与 fixture 元组形态一致的 `(rule, message)`。
    pub fn as_tuple(&self) -> (String, String) {
        (self.rule.clone(), self.message.clone())
    }
}

/// `error_recovery._classify` 的分类结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorClassification {
    /// 机器可读错误类型(如 `file_not_found`、`validation`、`internal`)
    pub error_type: String,
    /// 人类可读恢复提示(agent_summary.next_step 同源)
    pub recovery_hint: String,
    /// 建议的后续工具(空串 = 无建议;如 `set_project_path`、`index`)
    pub suggested_tool: String,
}

// ---------- Python 值形态助手(消息逐字节对齐的关键) ----------

/// CPython 3.12 `Py_UNICODE_ISPRINTABLE` 判定为不可打印的码点闭区间表(Unicode 15.0.0)。
///
/// 不可打印 = 一般类别 Cc/Cf/Cs/Co/Cn/Zl/Zp/Zs(空格 U+0020 除外),与
/// `str.isprintable()` 取反一致。本表由 `/tmp/tsa-v312-venv/bin/python`
/// (CPython 3.12.16,unicodedata 15.0.0)对 `0x80..=0x10FFFF` 逐码点扫描生成,
/// 共 711 个升序且互不相交的闭区间。ASCII 段不入表:`< 0x20` 与 `0x7f` 必转义、
/// `0x20..=0x7e` 必可打印,由 [`py_repr_str`] 的固定规则处理。
static NON_PRINTABLE_RANGES: &[(u32, u32)] = &[
    (0x80, 0xa0),
    (0xad, 0xad),
    (0x378, 0x379),
    (0x380, 0x383),
    (0x38b, 0x38b),
    (0x38d, 0x38d),
    (0x3a2, 0x3a2),
    (0x530, 0x530),
    (0x557, 0x558),
    (0x58b, 0x58c),
    (0x590, 0x590),
    (0x5c8, 0x5cf),
    (0x5eb, 0x5ee),
    (0x5f5, 0x605),
    (0x61c, 0x61c),
    (0x6dd, 0x6dd),
    (0x70e, 0x70f),
    (0x74b, 0x74c),
    (0x7b2, 0x7bf),
    (0x7fb, 0x7fc),
    (0x82e, 0x82f),
    (0x83f, 0x83f),
    (0x85c, 0x85d),
    (0x85f, 0x85f),
    (0x86b, 0x86f),
    (0x88f, 0x897),
    (0x8e2, 0x8e2),
    (0x984, 0x984),
    (0x98d, 0x98e),
    (0x991, 0x992),
    (0x9a9, 0x9a9),
    (0x9b1, 0x9b1),
    (0x9b3, 0x9b5),
    (0x9ba, 0x9bb),
    (0x9c5, 0x9c6),
    (0x9c9, 0x9ca),
    (0x9cf, 0x9d6),
    (0x9d8, 0x9db),
    (0x9de, 0x9de),
    (0x9e4, 0x9e5),
    (0x9ff, 0xa00),
    (0xa04, 0xa04),
    (0xa0b, 0xa0e),
    (0xa11, 0xa12),
    (0xa29, 0xa29),
    (0xa31, 0xa31),
    (0xa34, 0xa34),
    (0xa37, 0xa37),
    (0xa3a, 0xa3b),
    (0xa3d, 0xa3d),
    (0xa43, 0xa46),
    (0xa49, 0xa4a),
    (0xa4e, 0xa50),
    (0xa52, 0xa58),
    (0xa5d, 0xa5d),
    (0xa5f, 0xa65),
    (0xa77, 0xa80),
    (0xa84, 0xa84),
    (0xa8e, 0xa8e),
    (0xa92, 0xa92),
    (0xaa9, 0xaa9),
    (0xab1, 0xab1),
    (0xab4, 0xab4),
    (0xaba, 0xabb),
    (0xac6, 0xac6),
    (0xaca, 0xaca),
    (0xace, 0xacf),
    (0xad1, 0xadf),
    (0xae4, 0xae5),
    (0xaf2, 0xaf8),
    (0xb00, 0xb00),
    (0xb04, 0xb04),
    (0xb0d, 0xb0e),
    (0xb11, 0xb12),
    (0xb29, 0xb29),
    (0xb31, 0xb31),
    (0xb34, 0xb34),
    (0xb3a, 0xb3b),
    (0xb45, 0xb46),
    (0xb49, 0xb4a),
    (0xb4e, 0xb54),
    (0xb58, 0xb5b),
    (0xb5e, 0xb5e),
    (0xb64, 0xb65),
    (0xb78, 0xb81),
    (0xb84, 0xb84),
    (0xb8b, 0xb8d),
    (0xb91, 0xb91),
    (0xb96, 0xb98),
    (0xb9b, 0xb9b),
    (0xb9d, 0xb9d),
    (0xba0, 0xba2),
    (0xba5, 0xba7),
    (0xbab, 0xbad),
    (0xbba, 0xbbd),
    (0xbc3, 0xbc5),
    (0xbc9, 0xbc9),
    (0xbce, 0xbcf),
    (0xbd1, 0xbd6),
    (0xbd8, 0xbe5),
    (0xbfb, 0xbff),
    (0xc0d, 0xc0d),
    (0xc11, 0xc11),
    (0xc29, 0xc29),
    (0xc3a, 0xc3b),
    (0xc45, 0xc45),
    (0xc49, 0xc49),
    (0xc4e, 0xc54),
    (0xc57, 0xc57),
    (0xc5b, 0xc5c),
    (0xc5e, 0xc5f),
    (0xc64, 0xc65),
    (0xc70, 0xc76),
    (0xc8d, 0xc8d),
    (0xc91, 0xc91),
    (0xca9, 0xca9),
    (0xcb4, 0xcb4),
    (0xcba, 0xcbb),
    (0xcc5, 0xcc5),
    (0xcc9, 0xcc9),
    (0xcce, 0xcd4),
    (0xcd7, 0xcdc),
    (0xcdf, 0xcdf),
    (0xce4, 0xce5),
    (0xcf0, 0xcf0),
    (0xcf4, 0xcff),
    (0xd0d, 0xd0d),
    (0xd11, 0xd11),
    (0xd45, 0xd45),
    (0xd49, 0xd49),
    (0xd50, 0xd53),
    (0xd64, 0xd65),
    (0xd80, 0xd80),
    (0xd84, 0xd84),
    (0xd97, 0xd99),
    (0xdb2, 0xdb2),
    (0xdbc, 0xdbc),
    (0xdbe, 0xdbf),
    (0xdc7, 0xdc9),
    (0xdcb, 0xdce),
    (0xdd5, 0xdd5),
    (0xdd7, 0xdd7),
    (0xde0, 0xde5),
    (0xdf0, 0xdf1),
    (0xdf5, 0xe00),
    (0xe3b, 0xe3e),
    (0xe5c, 0xe80),
    (0xe83, 0xe83),
    (0xe85, 0xe85),
    (0xe8b, 0xe8b),
    (0xea4, 0xea4),
    (0xea6, 0xea6),
    (0xebe, 0xebf),
    (0xec5, 0xec5),
    (0xec7, 0xec7),
    (0xecf, 0xecf),
    (0xeda, 0xedb),
    (0xee0, 0xeff),
    (0xf48, 0xf48),
    (0xf6d, 0xf70),
    (0xf98, 0xf98),
    (0xfbd, 0xfbd),
    (0xfcd, 0xfcd),
    (0xfdb, 0xfff),
    (0x10c6, 0x10c6),
    (0x10c8, 0x10cc),
    (0x10ce, 0x10cf),
    (0x1249, 0x1249),
    (0x124e, 0x124f),
    (0x1257, 0x1257),
    (0x1259, 0x1259),
    (0x125e, 0x125f),
    (0x1289, 0x1289),
    (0x128e, 0x128f),
    (0x12b1, 0x12b1),
    (0x12b6, 0x12b7),
    (0x12bf, 0x12bf),
    (0x12c1, 0x12c1),
    (0x12c6, 0x12c7),
    (0x12d7, 0x12d7),
    (0x1311, 0x1311),
    (0x1316, 0x1317),
    (0x135b, 0x135c),
    (0x137d, 0x137f),
    (0x139a, 0x139f),
    (0x13f6, 0x13f7),
    (0x13fe, 0x13ff),
    (0x1680, 0x1680),
    (0x169d, 0x169f),
    (0x16f9, 0x16ff),
    (0x1716, 0x171e),
    (0x1737, 0x173f),
    (0x1754, 0x175f),
    (0x176d, 0x176d),
    (0x1771, 0x1771),
    (0x1774, 0x177f),
    (0x17de, 0x17df),
    (0x17ea, 0x17ef),
    (0x17fa, 0x17ff),
    (0x180e, 0x180e),
    (0x181a, 0x181f),
    (0x1879, 0x187f),
    (0x18ab, 0x18af),
    (0x18f6, 0x18ff),
    (0x191f, 0x191f),
    (0x192c, 0x192f),
    (0x193c, 0x193f),
    (0x1941, 0x1943),
    (0x196e, 0x196f),
    (0x1975, 0x197f),
    (0x19ac, 0x19af),
    (0x19ca, 0x19cf),
    (0x19db, 0x19dd),
    (0x1a1c, 0x1a1d),
    (0x1a5f, 0x1a5f),
    (0x1a7d, 0x1a7e),
    (0x1a8a, 0x1a8f),
    (0x1a9a, 0x1a9f),
    (0x1aae, 0x1aaf),
    (0x1acf, 0x1aff),
    (0x1b4d, 0x1b4f),
    (0x1b7f, 0x1b7f),
    (0x1bf4, 0x1bfb),
    (0x1c38, 0x1c3a),
    (0x1c4a, 0x1c4c),
    (0x1c89, 0x1c8f),
    (0x1cbb, 0x1cbc),
    (0x1cc8, 0x1ccf),
    (0x1cfb, 0x1cff),
    (0x1f16, 0x1f17),
    (0x1f1e, 0x1f1f),
    (0x1f46, 0x1f47),
    (0x1f4e, 0x1f4f),
    (0x1f58, 0x1f58),
    (0x1f5a, 0x1f5a),
    (0x1f5c, 0x1f5c),
    (0x1f5e, 0x1f5e),
    (0x1f7e, 0x1f7f),
    (0x1fb5, 0x1fb5),
    (0x1fc5, 0x1fc5),
    (0x1fd4, 0x1fd5),
    (0x1fdc, 0x1fdc),
    (0x1ff0, 0x1ff1),
    (0x1ff5, 0x1ff5),
    (0x1fff, 0x200f),
    (0x2028, 0x202f),
    (0x205f, 0x206f),
    (0x2072, 0x2073),
    (0x208f, 0x208f),
    (0x209d, 0x209f),
    (0x20c1, 0x20cf),
    (0x20f1, 0x20ff),
    (0x218c, 0x218f),
    (0x2427, 0x243f),
    (0x244b, 0x245f),
    (0x2b74, 0x2b75),
    (0x2b96, 0x2b96),
    (0x2cf4, 0x2cf8),
    (0x2d26, 0x2d26),
    (0x2d28, 0x2d2c),
    (0x2d2e, 0x2d2f),
    (0x2d68, 0x2d6e),
    (0x2d71, 0x2d7e),
    (0x2d97, 0x2d9f),
    (0x2da7, 0x2da7),
    (0x2daf, 0x2daf),
    (0x2db7, 0x2db7),
    (0x2dbf, 0x2dbf),
    (0x2dc7, 0x2dc7),
    (0x2dcf, 0x2dcf),
    (0x2dd7, 0x2dd7),
    (0x2ddf, 0x2ddf),
    (0x2e5e, 0x2e7f),
    (0x2e9a, 0x2e9a),
    (0x2ef4, 0x2eff),
    (0x2fd6, 0x2fef),
    (0x2ffc, 0x3000),
    (0x3040, 0x3040),
    (0x3097, 0x3098),
    (0x3100, 0x3104),
    (0x3130, 0x3130),
    (0x318f, 0x318f),
    (0x31e4, 0x31ef),
    (0x321f, 0x321f),
    (0xa48d, 0xa48f),
    (0xa4c7, 0xa4cf),
    (0xa62c, 0xa63f),
    (0xa6f8, 0xa6ff),
    (0xa7cb, 0xa7cf),
    (0xa7d2, 0xa7d2),
    (0xa7d4, 0xa7d4),
    (0xa7da, 0xa7f1),
    (0xa82d, 0xa82f),
    (0xa83a, 0xa83f),
    (0xa878, 0xa87f),
    (0xa8c6, 0xa8cd),
    (0xa8da, 0xa8df),
    (0xa954, 0xa95e),
    (0xa97d, 0xa97f),
    (0xa9ce, 0xa9ce),
    (0xa9da, 0xa9dd),
    (0xa9ff, 0xa9ff),
    (0xaa37, 0xaa3f),
    (0xaa4e, 0xaa4f),
    (0xaa5a, 0xaa5b),
    (0xaac3, 0xaada),
    (0xaaf7, 0xab00),
    (0xab07, 0xab08),
    (0xab0f, 0xab10),
    (0xab17, 0xab1f),
    (0xab27, 0xab27),
    (0xab2f, 0xab2f),
    (0xab6c, 0xab6f),
    (0xabee, 0xabef),
    (0xabfa, 0xabff),
    (0xd7a4, 0xd7af),
    (0xd7c7, 0xd7ca),
    (0xd7fc, 0xf8ff),
    (0xfa6e, 0xfa6f),
    (0xfada, 0xfaff),
    (0xfb07, 0xfb12),
    (0xfb18, 0xfb1c),
    (0xfb37, 0xfb37),
    (0xfb3d, 0xfb3d),
    (0xfb3f, 0xfb3f),
    (0xfb42, 0xfb42),
    (0xfb45, 0xfb45),
    (0xfbc3, 0xfbd2),
    (0xfd90, 0xfd91),
    (0xfdc8, 0xfdce),
    (0xfdd0, 0xfdef),
    (0xfe1a, 0xfe1f),
    (0xfe53, 0xfe53),
    (0xfe67, 0xfe67),
    (0xfe6c, 0xfe6f),
    (0xfe75, 0xfe75),
    (0xfefd, 0xff00),
    (0xffbf, 0xffc1),
    (0xffc8, 0xffc9),
    (0xffd0, 0xffd1),
    (0xffd8, 0xffd9),
    (0xffdd, 0xffdf),
    (0xffe7, 0xffe7),
    (0xffef, 0xfffb),
    (0xfffe, 0xffff),
    (0x1000c, 0x1000c),
    (0x10027, 0x10027),
    (0x1003b, 0x1003b),
    (0x1003e, 0x1003e),
    (0x1004e, 0x1004f),
    (0x1005e, 0x1007f),
    (0x100fb, 0x100ff),
    (0x10103, 0x10106),
    (0x10134, 0x10136),
    (0x1018f, 0x1018f),
    (0x1019d, 0x1019f),
    (0x101a1, 0x101cf),
    (0x101fe, 0x1027f),
    (0x1029d, 0x1029f),
    (0x102d1, 0x102df),
    (0x102fc, 0x102ff),
    (0x10324, 0x1032c),
    (0x1034b, 0x1034f),
    (0x1037b, 0x1037f),
    (0x1039e, 0x1039e),
    (0x103c4, 0x103c7),
    (0x103d6, 0x103ff),
    (0x1049e, 0x1049f),
    (0x104aa, 0x104af),
    (0x104d4, 0x104d7),
    (0x104fc, 0x104ff),
    (0x10528, 0x1052f),
    (0x10564, 0x1056e),
    (0x1057b, 0x1057b),
    (0x1058b, 0x1058b),
    (0x10593, 0x10593),
    (0x10596, 0x10596),
    (0x105a2, 0x105a2),
    (0x105b2, 0x105b2),
    (0x105ba, 0x105ba),
    (0x105bd, 0x105ff),
    (0x10737, 0x1073f),
    (0x10756, 0x1075f),
    (0x10768, 0x1077f),
    (0x10786, 0x10786),
    (0x107b1, 0x107b1),
    (0x107bb, 0x107ff),
    (0x10806, 0x10807),
    (0x10809, 0x10809),
    (0x10836, 0x10836),
    (0x10839, 0x1083b),
    (0x1083d, 0x1083e),
    (0x10856, 0x10856),
    (0x1089f, 0x108a6),
    (0x108b0, 0x108df),
    (0x108f3, 0x108f3),
    (0x108f6, 0x108fa),
    (0x1091c, 0x1091e),
    (0x1093a, 0x1093e),
    (0x10940, 0x1097f),
    (0x109b8, 0x109bb),
    (0x109d0, 0x109d1),
    (0x10a04, 0x10a04),
    (0x10a07, 0x10a0b),
    (0x10a14, 0x10a14),
    (0x10a18, 0x10a18),
    (0x10a36, 0x10a37),
    (0x10a3b, 0x10a3e),
    (0x10a49, 0x10a4f),
    (0x10a59, 0x10a5f),
    (0x10aa0, 0x10abf),
    (0x10ae7, 0x10aea),
    (0x10af7, 0x10aff),
    (0x10b36, 0x10b38),
    (0x10b56, 0x10b57),
    (0x10b73, 0x10b77),
    (0x10b92, 0x10b98),
    (0x10b9d, 0x10ba8),
    (0x10bb0, 0x10bff),
    (0x10c49, 0x10c7f),
    (0x10cb3, 0x10cbf),
    (0x10cf3, 0x10cf9),
    (0x10d28, 0x10d2f),
    (0x10d3a, 0x10e5f),
    (0x10e7f, 0x10e7f),
    (0x10eaa, 0x10eaa),
    (0x10eae, 0x10eaf),
    (0x10eb2, 0x10efc),
    (0x10f28, 0x10f2f),
    (0x10f5a, 0x10f6f),
    (0x10f8a, 0x10faf),
    (0x10fcc, 0x10fdf),
    (0x10ff7, 0x10fff),
    (0x1104e, 0x11051),
    (0x11076, 0x1107e),
    (0x110bd, 0x110bd),
    (0x110c3, 0x110cf),
    (0x110e9, 0x110ef),
    (0x110fa, 0x110ff),
    (0x11135, 0x11135),
    (0x11148, 0x1114f),
    (0x11177, 0x1117f),
    (0x111e0, 0x111e0),
    (0x111f5, 0x111ff),
    (0x11212, 0x11212),
    (0x11242, 0x1127f),
    (0x11287, 0x11287),
    (0x11289, 0x11289),
    (0x1128e, 0x1128e),
    (0x1129e, 0x1129e),
    (0x112aa, 0x112af),
    (0x112eb, 0x112ef),
    (0x112fa, 0x112ff),
    (0x11304, 0x11304),
    (0x1130d, 0x1130e),
    (0x11311, 0x11312),
    (0x11329, 0x11329),
    (0x11331, 0x11331),
    (0x11334, 0x11334),
    (0x1133a, 0x1133a),
    (0x11345, 0x11346),
    (0x11349, 0x1134a),
    (0x1134e, 0x1134f),
    (0x11351, 0x11356),
    (0x11358, 0x1135c),
    (0x11364, 0x11365),
    (0x1136d, 0x1136f),
    (0x11375, 0x113ff),
    (0x1145c, 0x1145c),
    (0x11462, 0x1147f),
    (0x114c8, 0x114cf),
    (0x114da, 0x1157f),
    (0x115b6, 0x115b7),
    (0x115de, 0x115ff),
    (0x11645, 0x1164f),
    (0x1165a, 0x1165f),
    (0x1166d, 0x1167f),
    (0x116ba, 0x116bf),
    (0x116ca, 0x116ff),
    (0x1171b, 0x1171c),
    (0x1172c, 0x1172f),
    (0x11747, 0x117ff),
    (0x1183c, 0x1189f),
    (0x118f3, 0x118fe),
    (0x11907, 0x11908),
    (0x1190a, 0x1190b),
    (0x11914, 0x11914),
    (0x11917, 0x11917),
    (0x11936, 0x11936),
    (0x11939, 0x1193a),
    (0x11947, 0x1194f),
    (0x1195a, 0x1199f),
    (0x119a8, 0x119a9),
    (0x119d8, 0x119d9),
    (0x119e5, 0x119ff),
    (0x11a48, 0x11a4f),
    (0x11aa3, 0x11aaf),
    (0x11af9, 0x11aff),
    (0x11b0a, 0x11bff),
    (0x11c09, 0x11c09),
    (0x11c37, 0x11c37),
    (0x11c46, 0x11c4f),
    (0x11c6d, 0x11c6f),
    (0x11c90, 0x11c91),
    (0x11ca8, 0x11ca8),
    (0x11cb7, 0x11cff),
    (0x11d07, 0x11d07),
    (0x11d0a, 0x11d0a),
    (0x11d37, 0x11d39),
    (0x11d3b, 0x11d3b),
    (0x11d3e, 0x11d3e),
    (0x11d48, 0x11d4f),
    (0x11d5a, 0x11d5f),
    (0x11d66, 0x11d66),
    (0x11d69, 0x11d69),
    (0x11d8f, 0x11d8f),
    (0x11d92, 0x11d92),
    (0x11d99, 0x11d9f),
    (0x11daa, 0x11edf),
    (0x11ef9, 0x11eff),
    (0x11f11, 0x11f11),
    (0x11f3b, 0x11f3d),
    (0x11f5a, 0x11faf),
    (0x11fb1, 0x11fbf),
    (0x11ff2, 0x11ffe),
    (0x1239a, 0x123ff),
    (0x1246f, 0x1246f),
    (0x12475, 0x1247f),
    (0x12544, 0x12f8f),
    (0x12ff3, 0x12fff),
    (0x13430, 0x1343f),
    (0x13456, 0x143ff),
    (0x14647, 0x167ff),
    (0x16a39, 0x16a3f),
    (0x16a5f, 0x16a5f),
    (0x16a6a, 0x16a6d),
    (0x16abf, 0x16abf),
    (0x16aca, 0x16acf),
    (0x16aee, 0x16aef),
    (0x16af6, 0x16aff),
    (0x16b46, 0x16b4f),
    (0x16b5a, 0x16b5a),
    (0x16b62, 0x16b62),
    (0x16b78, 0x16b7c),
    (0x16b90, 0x16e3f),
    (0x16e9b, 0x16eff),
    (0x16f4b, 0x16f4e),
    (0x16f88, 0x16f8e),
    (0x16fa0, 0x16fdf),
    (0x16fe5, 0x16fef),
    (0x16ff2, 0x16fff),
    (0x187f8, 0x187ff),
    (0x18cd6, 0x18cff),
    (0x18d09, 0x1afef),
    (0x1aff4, 0x1aff4),
    (0x1affc, 0x1affc),
    (0x1afff, 0x1afff),
    (0x1b123, 0x1b131),
    (0x1b133, 0x1b14f),
    (0x1b153, 0x1b154),
    (0x1b156, 0x1b163),
    (0x1b168, 0x1b16f),
    (0x1b2fc, 0x1bbff),
    (0x1bc6b, 0x1bc6f),
    (0x1bc7d, 0x1bc7f),
    (0x1bc89, 0x1bc8f),
    (0x1bc9a, 0x1bc9b),
    (0x1bca0, 0x1ceff),
    (0x1cf2e, 0x1cf2f),
    (0x1cf47, 0x1cf4f),
    (0x1cfc4, 0x1cfff),
    (0x1d0f6, 0x1d0ff),
    (0x1d127, 0x1d128),
    (0x1d173, 0x1d17a),
    (0x1d1eb, 0x1d1ff),
    (0x1d246, 0x1d2bf),
    (0x1d2d4, 0x1d2df),
    (0x1d2f4, 0x1d2ff),
    (0x1d357, 0x1d35f),
    (0x1d379, 0x1d3ff),
    (0x1d455, 0x1d455),
    (0x1d49d, 0x1d49d),
    (0x1d4a0, 0x1d4a1),
    (0x1d4a3, 0x1d4a4),
    (0x1d4a7, 0x1d4a8),
    (0x1d4ad, 0x1d4ad),
    (0x1d4ba, 0x1d4ba),
    (0x1d4bc, 0x1d4bc),
    (0x1d4c4, 0x1d4c4),
    (0x1d506, 0x1d506),
    (0x1d50b, 0x1d50c),
    (0x1d515, 0x1d515),
    (0x1d51d, 0x1d51d),
    (0x1d53a, 0x1d53a),
    (0x1d53f, 0x1d53f),
    (0x1d545, 0x1d545),
    (0x1d547, 0x1d549),
    (0x1d551, 0x1d551),
    (0x1d6a6, 0x1d6a7),
    (0x1d7cc, 0x1d7cd),
    (0x1da8c, 0x1da9a),
    (0x1daa0, 0x1daa0),
    (0x1dab0, 0x1deff),
    (0x1df1f, 0x1df24),
    (0x1df2b, 0x1dfff),
    (0x1e007, 0x1e007),
    (0x1e019, 0x1e01a),
    (0x1e022, 0x1e022),
    (0x1e025, 0x1e025),
    (0x1e02b, 0x1e02f),
    (0x1e06e, 0x1e08e),
    (0x1e090, 0x1e0ff),
    (0x1e12d, 0x1e12f),
    (0x1e13e, 0x1e13f),
    (0x1e14a, 0x1e14d),
    (0x1e150, 0x1e28f),
    (0x1e2af, 0x1e2bf),
    (0x1e2fa, 0x1e2fe),
    (0x1e300, 0x1e4cf),
    (0x1e4fa, 0x1e7df),
    (0x1e7e7, 0x1e7e7),
    (0x1e7ec, 0x1e7ec),
    (0x1e7ef, 0x1e7ef),
    (0x1e7ff, 0x1e7ff),
    (0x1e8c5, 0x1e8c6),
    (0x1e8d7, 0x1e8ff),
    (0x1e94c, 0x1e94f),
    (0x1e95a, 0x1e95d),
    (0x1e960, 0x1ec70),
    (0x1ecb5, 0x1ed00),
    (0x1ed3e, 0x1edff),
    (0x1ee04, 0x1ee04),
    (0x1ee20, 0x1ee20),
    (0x1ee23, 0x1ee23),
    (0x1ee25, 0x1ee26),
    (0x1ee28, 0x1ee28),
    (0x1ee33, 0x1ee33),
    (0x1ee38, 0x1ee38),
    (0x1ee3a, 0x1ee3a),
    (0x1ee3c, 0x1ee41),
    (0x1ee43, 0x1ee46),
    (0x1ee48, 0x1ee48),
    (0x1ee4a, 0x1ee4a),
    (0x1ee4c, 0x1ee4c),
    (0x1ee50, 0x1ee50),
    (0x1ee53, 0x1ee53),
    (0x1ee55, 0x1ee56),
    (0x1ee58, 0x1ee58),
    (0x1ee5a, 0x1ee5a),
    (0x1ee5c, 0x1ee5c),
    (0x1ee5e, 0x1ee5e),
    (0x1ee60, 0x1ee60),
    (0x1ee63, 0x1ee63),
    (0x1ee65, 0x1ee66),
    (0x1ee6b, 0x1ee6b),
    (0x1ee73, 0x1ee73),
    (0x1ee78, 0x1ee78),
    (0x1ee7d, 0x1ee7d),
    (0x1ee7f, 0x1ee7f),
    (0x1ee8a, 0x1ee8a),
    (0x1ee9c, 0x1eea0),
    (0x1eea4, 0x1eea4),
    (0x1eeaa, 0x1eeaa),
    (0x1eebc, 0x1eeef),
    (0x1eef2, 0x1efff),
    (0x1f02c, 0x1f02f),
    (0x1f094, 0x1f09f),
    (0x1f0af, 0x1f0b0),
    (0x1f0c0, 0x1f0c0),
    (0x1f0d0, 0x1f0d0),
    (0x1f0f6, 0x1f0ff),
    (0x1f1ae, 0x1f1e5),
    (0x1f203, 0x1f20f),
    (0x1f23c, 0x1f23f),
    (0x1f249, 0x1f24f),
    (0x1f252, 0x1f25f),
    (0x1f266, 0x1f2ff),
    (0x1f6d8, 0x1f6db),
    (0x1f6ed, 0x1f6ef),
    (0x1f6fd, 0x1f6ff),
    (0x1f777, 0x1f77a),
    (0x1f7da, 0x1f7df),
    (0x1f7ec, 0x1f7ef),
    (0x1f7f1, 0x1f7ff),
    (0x1f80c, 0x1f80f),
    (0x1f848, 0x1f84f),
    (0x1f85a, 0x1f85f),
    (0x1f888, 0x1f88f),
    (0x1f8ae, 0x1f8af),
    (0x1f8b2, 0x1f8ff),
    (0x1fa54, 0x1fa5f),
    (0x1fa6e, 0x1fa6f),
    (0x1fa7d, 0x1fa7f),
    (0x1fa89, 0x1fa8f),
    (0x1fabe, 0x1fabe),
    (0x1fac6, 0x1facd),
    (0x1fadc, 0x1fadf),
    (0x1fae9, 0x1faef),
    (0x1faf9, 0x1faff),
    (0x1fb93, 0x1fb93),
    (0x1fbcb, 0x1fbef),
    (0x1fbfa, 0x1ffff),
    (0x2a6e0, 0x2a6ff),
    (0x2b73a, 0x2b73f),
    (0x2b81e, 0x2b81f),
    (0x2cea2, 0x2ceaf),
    (0x2ebe1, 0x2f7ff),
    (0x2fa1e, 0x2ffff),
    (0x3134b, 0x3134f),
    (0x323b0, 0xe00ff),
    (0xe01f0, 0x10ffff),
];

/// `ch` 在 CPython 3.12(Unicode 15.0.0)语义下是否为可打印字符。
///
/// ASCII 段固定为 `0x20..=0x7e`(空格可打印,控制字符与 DEL 由调用方转义);
/// 非 ASCII 段对不可打印区间表二分判定。
fn py_is_printable(ch: char) -> bool {
    let cp = ch as u32;
    if cp < 0x80 {
        return (0x20..=0x7e).contains(&cp);
    }
    // 比较器返回「区间相对 cp」的序:区间整体小于 cp → Less,大于 → Greater
    NON_PRINTABLE_RANGES
        .binary_search_by(|&(lo, hi)| {
            if cp > hi {
                Ordering::Less
            } else if cp < lo {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        })
        .is_err()
}

/// CPython 3.12 `str` 的 `repr()`(`Objects/unicodeobject.c` 的 `unicode_repr`)精确对齐:
///
/// - 外层引号:含 `'` 且不含 `"` 时用 `"` 包裹,否则用 `'`;只转义与外层引号相同的
///   引号字符,另一种引号原样保留。
/// - 逐字符转义:`\\`、`\t`、`\n`、`\r` 用短名转义;其余不可打印字符按码点所在
///   平面选 `\xNN`(< U+0100)/ `\uNNNN`(< U+10000)/ `\UNNNNNNNN`(≥ U+10000),
///   十六进制一律小写;可打印字符(含中文、emoji 等非 ASCII)原样输出。
pub(crate) fn py_repr_str(s: &str) -> String {
    // 外层引号选择:含 `'` 且不含 `"` 时用 `"`;否则用 `'`
    let quote = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::with_capacity(s.len() + 2);
    out.push(quote);
    for ch in s.chars() {
        match ch {
            // 反斜杠与三个短名转义优先于可打印性判定(与 unicode_repr 的分支序一致)
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            // 仅与外层引号相同的引号才转义
            _ if ch == quote => {
                out.push('\\');
                out.push(ch);
            }
            // 可打印字符(全部可打印 ASCII 与可打印非 ASCII)原样输出
            _ if py_is_printable(ch) => out.push(ch),
            // 其余不可打印字符按码点所在平面转义(小写十六进制)
            _ => {
                let cp = ch as u32;
                if cp < 0x100 {
                    out.push_str(&format!("\\x{cp:02x}"));
                } else if cp < 0x10000 {
                    out.push_str(&format!("\\u{cp:04x}"));
                } else {
                    out.push_str(&format!("\\U{cp:08x}"));
                }
            }
        }
    }
    out.push(quote);
    out
}

/// CPython `repr(value)`:str/bool/None/int/float/list 与 Python 逐字一致
/// (float 走 serde_json 的最短表示,与 CPython repr 同源);dict 形态契约测试
/// 未覆盖,退化为近似输出(键序按 JSON 出现序)。
pub(crate) fn py_repr(value: &Value) -> String {
    match value {
        Value::String(s) => py_repr_str(s),
        Value::Bool(b) => if *b { "True" } else { "False" }.to_string(),
        Value::Null => "None".to_string(),
        Value::Number(n) => serde_json::to_string(n).unwrap_or_else(|_| "0".to_string()),
        Value::Array(items) => {
            format!(
                "[{}]",
                items.iter().map(py_repr).collect::<Vec<_>>().join(", ")
            )
        }
        Value::Object(map) => format!(
            "{{{}}}",
            map.iter()
                .map(|(k, v)| format!("{}: {}", py_repr_str(k), py_repr(v)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// CPython `str(value)`:仅 str 与 repr 不同(无引号),其余与 repr 一致。
fn py_str(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => py_repr(other),
    }
}

/// Python 侧 `type(value).__name__`(断言消息中的类型名)。
fn py_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        // Python 区分 int / float;serde_json 的整数存储即 int 形态
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                "int"
            } else {
                "float"
            }
        }
        Value::String(_) => "str",
        Value::Array(_) => "list",
        Value::Object(_) => "dict",
    }
}

/// Python 真值判定(空串/0/false/None/空容器为假)。
fn py_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// Python `isinstance(value, int) and not isinstance(value, bool)` 的整数值。
fn py_int(value: Option<&Value>) -> Option<i64> {
    let number = value?.as_number()?;
    if let Some(i) = number.as_i64() {
        return Some(i);
    }
    // Python int 任意精度;u64 超出 i64 时饱和放弃(契约测试未覆盖)
    number.as_u64().and_then(|u| i64::try_from(u).ok())
}

/// 字符串列表的 Python repr 形态(如 `['ERROR', 'NOT_FOUND']`)。
fn str_list_repr(items: &[&str]) -> String {
    format!(
        "[{}]",
        items
            .iter()
            .map(|s| py_repr_str(s))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// verdict 是否为「真值」:`n/a`/空串/非 str 均视为未设置(`_real`)。
fn real_verdict(value: Option<&Value>) -> Option<&str> {
    match value {
        Some(Value::String(s)) if !s.is_empty() && s != "n/a" => Some(s.as_str()),
        _ => None,
    }
}

/// 消息前导 UPPER_SNAKE 错误码(`_LEADING_CODE`:`^([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)(?::|$)`)。
///
/// 手写等价匹配:首段 `[A-Z][A-Z0-9]*` 后必须跟至少一个非空 `_段`;捕获组之后
/// 必须是 `:` 或串尾。贪心消费后若终止符不匹配则整体不匹配(与回溯语义一致:
/// 组内任何更短的截断点后继字符均不属于 `:`/串尾)。
fn leading_error_code(message: &str) -> Option<&str> {
    let bytes = message.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_uppercase() {
        return None;
    }
    // 首段:首字符大写,其后贪心消费大写字母与数字
    let mut i = 1;
    while i < bytes.len() && (bytes[i].is_ascii_uppercase() || bytes[i].is_ascii_digit()) {
        i += 1;
    }
    // 至少一个 `_[A-Z0-9]+` 段(段体非空)
    let mut end = i;
    let mut matched = false;
    while i < bytes.len() && bytes[i] == b'_' {
        i += 1;
        let seg_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_uppercase() || bytes[i].is_ascii_digit()) {
            i += 1;
        }
        if i == seg_start {
            break; // 空段:回退到最后一个完整段
        }
        end = i;
        matched = true;
    }
    if !matched {
        return None;
    }
    // 捕获组之后必须是 ':' 或串尾
    if end == bytes.len() || bytes[end] == b':' {
        Some(&message[..end])
    } else {
        None
    }
}

/// reason 码取最后一个 `:` 之后段(UQL 的 `<stage>:<CODE>` 前缀剥离;无冒号则原样)。
fn reason_code_segment(reason: &str) -> &str {
    match reason.rfind(':') {
        Some(pos) => &reason[pos + 1..],
        None => reason,
    }
}

// ---------- 工厂函数族(_response_builder.py) ----------

/// 8 个 canonical verdict 字符串(SPEC §2.1;顺序即 Python 侧 `sorted(CANONICAL_VERDICTS)`):
/// `["CAUTION", "ERROR", "INFO", "NOT_FOUND", "REVIEW", "SAFE", "UNSAFE", "WARN"]`。
pub fn canonical_verdicts() -> &'static [&'static str] {
    &CANONICAL_VERDICTS_SORTED
}

/// 构造与 Python 逐字一致的 `InvalidVerdictError`。
fn invalid_verdict_error(verdict: &str) -> InvalidVerdictError {
    InvalidVerdictError {
        verdict: verdict.to_string(),
        message: format!(
            "verdict={} not in canonical set {}. Use build_error() for error responses.",
            py_repr_str(verdict),
            str_list_repr(&CANONICAL_VERDICTS_SORTED)
        ),
    }
}

/// `build_response(*, verdict, success=True, warnings=None, **fields)`。
///
/// 输出 `{"success", "verdict", **fields}`,warnings 非空时追加 `"warnings"`(拷贝为 list)。
/// verdict 不在 canonical 集合时立即返回 `Err(InvalidVerdictError)`。
pub fn build_response(
    verdict: &str,
    success: bool,
    warnings: Option<&[&str]>,
    fields: Map<String, Value>,
) -> Result<Value, InvalidVerdictError> {
    if !CANONICAL_VERDICTS_SORTED.contains(&verdict) {
        return Err(invalid_verdict_error(verdict));
    }
    // Python: {"success": ..., "verdict": ..., **fields};warnings 非空时追加
    let mut envelope = Map::new();
    envelope.insert("success".to_string(), json!(success));
    envelope.insert("verdict".to_string(), json!(verdict));
    for (key, value) in fields {
        envelope.insert(key, value);
    }
    if let Some(warnings) = warnings
        && !warnings.is_empty()
    {
        envelope.insert(
            "warnings".to_string(),
            Value::Array(warnings.iter().map(|w| json!(w)).collect()),
        );
    }
    Ok(Value::Object(envelope))
}

/// `build_error(*, error, verdict="ERROR", **fields)`。
///
/// 输出 `{"success": False, "verdict", "error", **fields}`;verdict 同样过 canonical 校验。
pub fn build_error(
    error: &str,
    verdict: &str,
    fields: Map<String, Value>,
) -> Result<Value, InvalidVerdictError> {
    // Python: build_response(verdict=verdict, success=False, error=error, **fields)
    // error 关键字先于 **fields,故 error 键排在 fields 之前
    let mut merged = Map::new();
    merged.insert("error".to_string(), json!(error));
    for (key, value) in fields {
        merged.insert(key, value);
    }
    build_response(verdict, false, None, merged)
}

/// `build_error_response(tool_name, error, verdict="ERROR", **fields)`。
///
/// 同 `build_error` 并追加 `"tool": tool_name`。
pub fn build_error_response(
    tool_name: &str,
    error: &str,
    verdict: &str,
    fields: Map<String, Value>,
) -> Result<Value, InvalidVerdictError> {
    // Python: build_error(error=error, verdict=verdict, tool=tool_name, **fields)
    let mut merged = Map::new();
    merged.insert("tool".to_string(), json!(tool_name));
    for (key, value) in fields {
        merged.insert(key, value);
    }
    build_error(error, verdict, merged)
}

/// `build_success_response(tool_name, data, verdict="INFO", duration_ms=None, **fields)`。
///
/// 输出 `{"success": True, "verdict", "tool", **data, **fields}`,`duration_ms` 非 None 时追加。
pub fn build_success_response(
    tool_name: &str,
    data: Map<String, Value>,
    verdict: &str,
    duration_ms: Option<f64>,
) -> Result<Value, InvalidVerdictError> {
    // Python: extra = {"tool": tool_name, **data, **fields};duration_ms 非 None 追加
    let mut extra = Map::new();
    extra.insert("tool".to_string(), json!(tool_name));
    for (key, value) in data {
        extra.insert(key, value);
    }
    if let Some(ms) = duration_ms {
        extra.insert("duration_ms".to_string(), json!(ms));
    }
    build_response(verdict, true, None, extra)
}

/// `build_agent_summary(verdict, message, recommendations=None, **fields)`。
///
/// 输出 `{"success": True, "verdict", "message", **fields}`,recommendations 非空时追加。
pub fn build_agent_summary(
    verdict: &str,
    message: &str,
    recommendations: Option<&[&str]>,
) -> Result<Value, InvalidVerdictError> {
    // Python: extra = {"message": message, **fields};recommendations 非空追加
    let mut extra = Map::new();
    extra.insert("message".to_string(), json!(message));
    if let Some(recommendations) = recommendations
        && !recommendations.is_empty()
    {
        extra.insert(
            "recommendations".to_string(),
            Value::Array(recommendations.iter().map(|r| json!(r)).collect()),
        );
    }
    build_response(verdict, true, None, extra)
}

// ---------- validate_tool_response / envelope_violations(tool_response.py) ----------

/// `validate_tool_response(payload, tool_name)` 的 Rust 形态。
///
/// Python 侧违规 raise `AssertionError`;此处返回 `Err(断言消息)`。
/// 判据(payload 必须 dict;`success` 必存在且为 bool;失败时必须有 `error: str`;
/// `verdict` 存在时必须 canonical)对应规则 1 `base`。
/// 消息格式见 fixture `envelope_validation.json` 的 `assertion_error` 字段。
pub fn validate_tool_response(payload: &Value, tool_name: &str) -> Result<(), String> {
    let Some(map) = payload.as_object() else {
        return Err(format!(
            "{tool_name}: ToolResponse must be a dict, got {}",
            py_type_name(payload)
        ));
    };
    let Some(success) = map.get("success") else {
        return Err(format!(
            "{tool_name}: ToolResponse must include a 'success' key"
        ));
    };
    if !success.is_boolean() {
        return Err(format!(
            "{tool_name}: ToolResponse['success'] must be bool, got {}",
            py_type_name(success)
        ));
    }
    if success.as_bool() == Some(false) {
        // 失败必须给出 error;成功允许完全没有
        let Some(error) = map.get("error") else {
            return Err(format!(
                "{tool_name}: ToolResponse with success=False must include 'error'"
            ));
        };
        if !error.is_string() {
            return Err(format!(
                "{tool_name}: ToolResponse['error'] must be str, got {}",
                py_type_name(error)
            ));
        }
    }
    // verdict 在场时必须 canonical(CLEAN/NEEDS_REVIEW 等会造成 agent 静默失调)
    if let Some(verdict_value) = map.get("verdict") {
        // 非 str 时按 base 消息返回 Err;库路径不因不变量破坏而 panic
        let Some(verdict) = verdict_value.as_str() else {
            return Err(format!(
                "{tool_name}: ToolResponse['verdict'] must be str, got {}",
                py_type_name(verdict_value)
            ));
        };
        if !CANONICAL_VERDICTS_SORTED.contains(&verdict) {
            return Err(format!(
                "{tool_name}: ToolResponse['verdict']={} is not in the canonical set {}",
                py_repr_str(verdict),
                str_list_repr(&CANONICAL_VERDICTS_SORTED)
            ));
        }
    }
    Ok(())
}

/// verdict / agent_summary 一致性规则(`_verdict_violations`)。
fn verdict_violations(payload: &Map<String, Value>) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    let top = real_verdict(payload.get("verdict"));
    let mut summary_map: Option<&Map<String, Value>> = None;
    if let Some(summary) = payload.get("agent_summary") {
        if !summary.is_object() {
            found.push((
                "agent-summary-shape".to_string(),
                format!(
                    "agent_summary must be a dict, got {}",
                    py_type_name(summary)
                ),
            ));
        } else {
            summary_map = summary.as_object();
        }
    }
    let inner = summary_map.and_then(|m| real_verdict(m.get("verdict")));
    if let Some(inner) = inner
        && !CANONICAL_VERDICTS_SORTED.contains(&inner)
    {
        found.push((
            "verdict-canonical".to_string(),
            format!(
                "agent_summary.verdict={} is not canonical",
                py_repr_str(inner)
            ),
        ));
    }
    if let (Some(top), Some(inner)) = (top, inner)
        && top != inner
    {
        found.push((
            "verdict-mirror".to_string(),
            format!(
                "verdict={} but agent_summary.verdict={}",
                py_repr_str(top),
                py_repr_str(inner)
            ),
        ));
    }
    let effective = top.or(inner);
    let success = payload.get("success").and_then(Value::as_bool);
    if success == Some(false)
        && let Some(effective) = effective
        && !FAILURE_VERDICTS.contains(&effective)
    {
        found.push((
            "failure-verdict".to_string(),
            format!(
                "success=False with verdict={}; expected one of {}",
                py_repr_str(effective),
                str_list_repr(&FAILURE_VERDICTS)
            ),
        ));
    }
    if success == Some(true) && effective == Some("ERROR") {
        found.push((
            "success-verdict".to_string(),
            "success=True with verdict='ERROR'".to_string(),
        ));
    }
    found
}

/// 失败响应机器码规则(`_error_code_violations`)。
fn error_code_violations(payload: &Map<String, Value>) -> Vec<(String, String)> {
    if payload.get("success").and_then(Value::as_bool) != Some(false) {
        return Vec::new();
    }
    for key in ["error_code", "error_type"] {
        if let Some(Value::String(s)) = payload.get(key)
            && !s.is_empty()
        {
            return Vec::new();
        }
    }
    vec![(
        "error-code".to_string(),
        "success=False without a machine-readable error_code/error_type".to_string(),
    )]
}

/// completeness 状态与原因码规则(`_completeness_violations`)。
fn completeness_violations(payload: &Map<String, Value>) -> Vec<(String, String)> {
    let Some(status_value) = payload.get("completeness") else {
        return Vec::new();
    };
    // 状态非 str 或不在闭集内时,按 completeness-status 规则返回违规;库路径不 panic
    let Some(status) = status_value
        .as_str()
        .filter(|s| COMPLETENESS_STATUSES.contains(s))
    else {
        return vec![(
            "completeness-status".to_string(),
            format!(
                "completeness={} is not one of {}",
                py_repr(status_value),
                str_list_repr(&COMPLETENESS_STATUSES)
            ),
        )];
    };
    let reasons = payload.get("completeness_reasons");
    let primary = payload.get("completeness_reason");
    if let Some(reasons) = reasons
        && !reasons.is_array()
    {
        return vec![(
            "completeness-reasons".to_string(),
            "completeness_reasons must be a list".to_string(),
        )];
    }
    let mut listed: Vec<&Value> = reasons
        .and_then(Value::as_array)
        .map(|list| list.iter().collect())
        .unwrap_or_default();
    // primary 在场而列表为空时,视作 [primary];用 if let 取代守卫后的 expect,避免库路径 panic
    if let Some(primary) = primary.filter(|p| !p.is_null())
        && listed.is_empty()
    {
        listed = vec![primary];
    }
    let mut found: Vec<(String, String)> = Vec::new();
    if status == "complete" && !listed.is_empty() {
        found.push((
            "completeness-reasons".to_string(),
            format!(
                "completeness='complete' carries reasons [{}]",
                listed
                    .iter()
                    .map(|v| py_repr(v))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ));
    }
    if status != "complete" && listed.is_empty() {
        found.push((
            "completeness-reasons".to_string(),
            format!("completeness={} names no reason code", py_repr_str(status)),
        ));
    }
    // primary 必须与 completeness_reasons[0] 一致(reasons 为非空 list 时才比较)
    if let Some(primary) = primary.filter(|p| !p.is_null())
        && let Some(Value::Array(reasons_list)) = reasons
        && !reasons_list.is_empty()
        && *primary != reasons_list[0]
    {
        found.push((
            "completeness-reasons".to_string(),
            format!(
                "completeness_reason={} is not completeness_reasons[0]",
                py_repr(primary)
            ),
        ));
    }
    // 原因码闭集校验(取最后一个 ':' 之后段;去重排序后报告)
    let mut unknown: Vec<String> = listed
        .iter()
        .map(|r| py_str(r))
        .filter(|r| {
            KNOWN_COMPLETENESS_REASONS
                .binary_search(&reason_code_segment(r))
                .is_err()
        })
        .collect();
    unknown.sort();
    unknown.dedup();
    if !unknown.is_empty() {
        let unknown_refs: Vec<&str> = unknown.iter().map(String::as_str).collect();
        found.push((
            "completeness-reason-code".to_string(),
            format!(
                "unknown completeness reason codes {}",
                str_list_repr(&unknown_refs)
            ),
        ));
    }
    found
}

/// truncation 规则(`_truncation_violations`)。
fn truncation_violations(payload: &Map<String, Value>) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    for flag in TRUNCATION_FLAGS {
        if let Some(value) = payload.get(flag)
            && !value.is_boolean()
        {
            found.push((
                "truncation".to_string(),
                format!("{flag} must be bool, got {}", py_type_name(value)),
            ));
        }
    }
    let truncated = payload.get("truncated").and_then(Value::as_bool);
    for (total_key, listed_key) in TRUNCATION_COUNT_PAIRS {
        let (Some(total), Some(listed)) = (
            py_int(payload.get(total_key)),
            py_int(payload.get(listed_key)),
        ) else {
            continue;
        };
        if listed > total {
            found.push((
                "truncation".to_string(),
                format!("{listed_key}={listed} exceeds {total_key}={total}"),
            ));
        } else if listed < total && truncated == Some(false) {
            found.push((
                "truncation".to_string(),
                format!("truncated=False but {listed_key}={listed} < {total_key}={total}"),
            ));
        }
    }
    found
}

/// `envelope_violations(payload, tool_name)`:返回全部 `(rule, message)` 违规,不抛异常;空列表 = 合规。
///
/// 必须覆盖 11 条 envelope 规则(fixture `rules_actually_fired` 已逐一验证)。
pub fn envelope_violations(payload: &Value, tool_name: &str) -> Vec<(String, String)> {
    // 规则 1 base:校验失败即短路返回
    if let Err(message) = validate_tool_response(payload, tool_name) {
        return vec![("base".to_string(), message)];
    }
    // base 通过意味着 payload 必为对象;若该不变量被破坏,按 base 规则返回等价违规而非 panic
    let Some(map) = payload.as_object() else {
        return vec![(
            "base".to_string(),
            format!(
                "{tool_name}: ToolResponse must be a dict, got {}",
                py_type_name(payload)
            ),
        )];
    };
    let mut found = verdict_violations(map);
    found.extend(error_code_violations(map));
    found.extend(completeness_violations(map));
    found.extend(truncation_violations(map));
    found
}

// ---------- 错误恢复(error_recovery.py) ----------

/// `_classify` 核心:15 条子串规则按序首中即停;未中时查异常类回退表;最终兜底 `internal`。
///
/// `exc_class` 为 `None` 或空串时对应 Python 侧不传 hint 的调用形态(直接兜底)。
fn classify_with_hint(error_msg: &str, exc_class: Option<&str>) -> ErrorClassification {
    let msg = error_msg.to_lowercase();
    for (pattern, error_type, recovery_hint, suggested_tool) in ERROR_RECOVERY_HINTS {
        if msg.contains(pattern) {
            return ErrorClassification {
                error_type: error_type.to_string(),
                recovery_hint: recovery_hint.to_string(),
                suggested_tool: suggested_tool.to_string(),
            };
        }
    }
    // 异常类回退表;未列出者兜底 internal
    let error_type = exc_class
        .filter(|class| !class.is_empty())
        .and_then(|class| EXC_CLASS_TO_TYPE.iter().find(|(name, _)| *name == class))
        .map_or_else(|| "internal".to_string(), |(_, t)| t.to_string());
    ErrorClassification {
        error_type,
        recovery_hint: "Review the error message and adjust your request.".to_string(),
        suggested_tool: String::new(),
    }
}

/// `error_recovery._classify(sanitized_message, exception_class)`。
///
/// 消息文本优先于异常类(15 条子串规则按序首中即停),异常类回退表次之,最终兜底 `internal`。
/// 对照 fixture `error_recovery.json` 的 `error_cases` 字段(12 个用例)。
pub fn classify_error(error_message: &str, exc_class: &str) -> ErrorClassification {
    classify_with_hint(error_message, Some(exc_class))
}

/// `_summary_line`:identifier 在场时 `<tool>: <type> — <identifier>`(em dash),否则 `<tool>: <type>`。
fn summary_line_for(tool_name: &str, error_type: &str, identifier: Option<&str>) -> String {
    match identifier {
        Some(identifier) => format!("{tool_name}: {error_type} — {identifier}"),
        None => format!("{tool_name}: {error_type}"),
    }
}

/// `_pick_identifier`:按 `file_path → symbol → query → roots[0] → mode` 取最有信息量的标识。
fn pick_identifier(arguments: Option<&Value>) -> (Option<String>, Option<String>) {
    let Some(map) = arguments.and_then(Value::as_object) else {
        return (None, None);
    };
    for key in IDENTIFIER_FIELDS {
        if let Some(Value::String(s)) = map.get(key)
            && !s.is_empty()
        {
            return (Some(key.to_string()), Some(s.clone()));
        }
        if key == "roots"
            && let Some(Value::Array(list)) = map.get(key)
            && let Some(first) = list.first()
            && let Value::String(s) = first
            && !s.is_empty()
        {
            return (Some("roots".to_string()), Some(s.clone()));
        }
    }
    (None, None)
}

/// `error_recovery.build_agent_friendly_error(tool_name, error, arguments=...)`。
///
/// 工具抛异常时的入口:产出 canonical 错误信封(含兼容别名 `error_category`/`recovery_hint`,
/// 从 arguments 镜像标识字段 `file_path → symbol → query → roots[0] → mode`)。
/// `error_message` 形如 `"FileNotFoundError: File not found: x.py"`(类名 + 冒号 + str(exc))。
/// 对照 fixture `error_recovery.json` 每个用例的 `build_agent_friendly_error` 字段。
pub fn build_agent_friendly_error(
    tool_name: &str,
    error_message: &str,
    exc_class: &str,
    arguments: Option<&Value>,
) -> Value {
    // 消息文本优先分类,异常类仅作回退提示
    let classification = classify_with_hint(error_message, Some(exc_class));
    let (identifier_key, identifier_value) = pick_identifier(arguments);
    let summary_line = summary_line_for(
        tool_name,
        &classification.error_type,
        identifier_value.as_deref(),
    );
    // _build_envelope 的键序:success → error → error_type → error_category → recovery_hint
    // → verdict → agent_summary → summary_line → [suggested_tool] → [identifier]
    let mut body = Map::new();
    body.insert("success".to_string(), json!(false));
    body.insert("error".to_string(), json!(error_message));
    body.insert("error_type".to_string(), json!(classification.error_type));
    // 向后兼容的别名:老调用方固定读取此键名
    body.insert(
        "error_category".to_string(),
        json!(classification.error_type),
    );
    body.insert(
        "recovery_hint".to_string(),
        json!(classification.recovery_hint),
    );
    // Wave 1a:verdict 镜像到顶层,使错误路径与成功路径同样可读 result["verdict"]
    body.insert("verdict".to_string(), json!("ERROR"));
    let mut agent_summary = Map::new();
    agent_summary.insert("summary_line".to_string(), json!(summary_line));
    agent_summary.insert("next_step".to_string(), json!(classification.recovery_hint));
    agent_summary.insert("verdict".to_string(), json!("ERROR"));
    body.insert("agent_summary".to_string(), Value::Object(agent_summary));
    body.insert("summary_line".to_string(), json!(summary_line));
    if !classification.suggested_tool.is_empty() {
        body.insert(
            "suggested_tool".to_string(),
            json!(classification.suggested_tool),
        );
    }
    if let (Some(key), Some(value)) = (&identifier_key, &identifier_value) {
        body.insert(key.clone(), json!(value));
    }
    Value::Object(body)
}

/// `_first_error_text`:errors 列表首条消息;多条时聚合为 `"<n> errors; first: <msg>"`。
fn first_error_text(errors: Option<&Value>) -> Option<String> {
    let list = errors?.as_array()?;
    if list.is_empty() {
        return None;
    }
    let first = &list[0];
    let text: Option<&str> = if let Some(obj) = first.as_object() {
        ["error", "message", "reason"].iter().find_map(|key| {
            obj.get(*key)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })
    } else {
        first.as_str().filter(|s| !s.is_empty())
    };
    let text = text?;
    if list.len() == 1 {
        Some(text.to_string())
    } else {
        Some(format!("{} errors; first: {text}", list.len()))
    }
}

/// `_derived_error_message`:生产者自己说过的话优先(message → errors → summary_line → status → 兜底)。
fn derived_error_message(response: &Map<String, Value>, tool_name: &str) -> String {
    if let Some(Value::String(message)) = response.get("message")
        && !message.is_empty()
    {
        return message.clone();
    }
    if let Some(listed) = first_error_text(response.get("errors")) {
        return listed;
    }
    let summary = response.get("agent_summary").and_then(Value::as_object);
    for candidate in [
        response.get("summary_line"),
        summary.and_then(|s| s.get("summary_line")),
    ] {
        if let Some(Value::String(s)) = candidate
            && !s.is_empty()
        {
            return s.clone();
        }
    }
    if let Some(Value::String(status)) = response.get("status")
        && !status.is_empty()
    {
        return format!("{tool_name} failed with status {}", py_repr_str(status));
    }
    format!("{tool_name} failed without reporting an error message")
}

/// `ensure_failure_identity`:给失败响应补 `error` 与机器码(已有者原样保留)。
fn ensure_failure_identity(response: &mut Map<String, Value>, tool_name: &str) {
    // error 缺失(None/空串)时从响应自身推导
    let error_missing = match response.get("error") {
        None => true,
        Some(Value::Null) => true,
        Some(Value::String(s)) => s.is_empty(),
        Some(_) => false,
    };
    if error_missing {
        let derived = derived_error_message(response, tool_name);
        response.insert("error".to_string(), json!(derived));
    }
    let has_code = ["error_code", "error_type"].iter().any(|key| {
        response
            .get(*key)
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
    });
    if !has_code {
        let error_text = response.get("error").map(py_str).unwrap_or_default();
        // 生产者常以自己的码开头("XXX: ...");该码优于猜测
        if let Some(code) = leading_error_code(&error_text) {
            response.insert("error_code".to_string(), json!(code));
        } else {
            let error_type = classify_with_hint(&error_text, None).error_type;
            response.insert("error_type".to_string(), json!(error_type));
        }
    }
}

/// `error_recovery.ensure_canonical_error_envelope(tool_name, payload, arguments=...)`。
///
/// 工具返回 `{success: False}` dict 时的补全入口:预设字段(`error_type`/`next_step`)不覆盖;
/// 缺 `error` 时从 `errors` 列表推导并从消息前导码推导 `error_code`。
/// 对照 fixture 的 `error_envelope_preserves_preset_fields`、`error_envelope_derives_identity`。
pub fn ensure_canonical_error_envelope(payload: &Value, tool_name: &str) -> Value {
    let Some(mut response) = payload.as_object().cloned() else {
        return payload.clone();
    };
    if response.get("success").and_then(Value::as_bool) != Some(false) {
        return Value::Object(response);
    }
    ensure_failure_identity(&mut response, tool_name);
    // error_msg = response.get("error") or response.get("message") or "Unknown error"
    let error_msg = match response
        .get("error")
        .filter(|v| py_truthy(v))
        .or_else(|| response.get("message").filter(|v| py_truthy(v)))
    {
        Some(value) => py_str(value),
        None => "Unknown error".to_string(),
    };
    let preset_error_type = response
        .get("error_type")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let classification = classify_with_hint(&error_msg, preset_error_type);
    let error_type = preset_error_type
        .map(str::to_string)
        .unwrap_or(classification.error_type.clone());
    let mut recovery_hint = classification.recovery_hint.clone();
    let suggested_tool = classification.suggested_tool.clone();
    // #1674:工具自己给出的 next_step 比通用提示更具体,不被 "Review the error message" 覆盖
    if let Some(Value::String(next_step)) = response.get("next_step")
        && !next_step.is_empty()
    {
        recovery_hint = next_step.clone();
    }
    // 标识字段:响应内已有的优先(顺序同 _IDENTIFIER_FIELDS);Rust 入口无 arguments 回退
    let mut identifier_key: Option<String> = None;
    let mut identifier_value: Option<String> = None;
    for key in IDENTIFIER_FIELDS {
        if let Some(Value::String(s)) = response.get(key)
            && !s.is_empty()
        {
            identifier_key = Some(key.to_string());
            identifier_value = Some(s.clone());
            break;
        }
        if key == "roots"
            && let Some(Value::Array(list)) = response.get(key)
            && let Some(Value::String(first)) = list.first()
            && !first.is_empty()
        {
            identifier_key = Some("roots".to_string());
            identifier_value = Some(first.clone());
            break;
        }
    }
    // summary_line 缺失时合成:标签优先 error_code,其次 error_type
    if !response
        .get("summary_line")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        let label = response
            .get("error_code")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(error_type.as_str());
        let synthesized = summary_line_for(tool_name, label, identifier_value.as_deref());
        response.insert("summary_line".to_string(), json!(synthesized));
    }
    let summary_line = response
        .get("summary_line")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    // setdefault 语义:预设字段不覆盖
    response
        .entry("error_type".to_string())
        .or_insert_with(|| json!(error_type.clone()));
    response
        .entry("error_category".to_string())
        .or_insert_with(|| json!(error_type.clone()));
    response
        .entry("recovery_hint".to_string())
        .or_insert_with(|| json!(recovery_hint.clone()));
    if !suggested_tool.is_empty() {
        response
            .entry("suggested_tool".to_string())
            .or_insert_with(|| json!(suggested_tool.clone()));
    }
    if let (Some(key), Some(value)) = (&identifier_key, &identifier_value) {
        response
            .entry(key.clone())
            .or_insert_with(|| json!(value.clone()));
    }
    // agent_summary 补全;verdict 双侧一致(优先真值,占位 "n/a" 视为缺失,兜底 ERROR)
    let mut agent_summary = response
        .get("agent_summary")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    agent_summary
        .entry("summary_line".to_string())
        .or_insert_with(|| json!(summary_line.clone()));
    agent_summary
        .entry("next_step".to_string())
        .or_insert_with(|| json!(recovery_hint.clone()));
    let verdict = real_verdict(response.get("verdict"))
        .or_else(|| real_verdict(agent_summary.get("verdict")))
        .unwrap_or("ERROR")
        .to_string();
    response.insert("verdict".to_string(), json!(verdict.clone()));
    agent_summary.insert("verdict".to_string(), json!(verdict));
    response.insert("agent_summary".to_string(), Value::Object(agent_summary));
    Value::Object(response)
}

// ---------- 成功路径补全(K12 / M14 / M10) ----------

/// K12 路径回显归一化(`_normalize_path_string`):`\` → `/`,循环剥掉前导 `./`。
///
/// 使 `./X` 与 `X` 字节一致;对照 fixture `k12_path_normalization.normalize_path_string_direct`
/// (`"./a\b.py"` → `"a/b.py"`)。
pub fn normalize_path_k12(path: &str) -> String {
    if path.is_empty() {
        return path.to_string();
    }
    let mut normalized = path.replace('\\', "/");
    while let Some(stripped) = normalized.strip_prefix("./") {
        normalized = stripped.to_string();
    }
    normalized
}

/// K12:原位归一化回显的 `file_path` / `source_file`。
fn normalize_echoed_file_path(response: &mut Map<String, Value>) {
    for key in FILE_PATH_ECHO_KEYS {
        if let Some(Value::String(s)) = response.get(key)
            && !s.is_empty()
        {
            let normalized = normalize_path_k12(s);
            if normalized != *s {
                response.insert(key.to_string(), json!(normalized));
            }
        }
    }
}

/// `Path(file).suffix` 的等价计算(小写;最后一个 `.` 且不在名字首位)。
fn path_suffix_lower(file_path: &str) -> String {
    let name = file_path.rsplit('/').next().unwrap_or("");
    match name.rfind('.') {
        Some(pos) if pos > 0 => name[pos..].to_lowercase(),
        _ => String::new(),
    }
}

/// `LanguageDetector.EXTENSION_MAPPING`:扩展名 → 语言名(小写)。
fn extension_language(extension: &str) -> Option<&'static str> {
    Some(match extension {
        // Java 系
        ".java" => "java",
        ".jsp" | ".jspx" => "jsp",
        // JavaScript / TypeScript 系
        ".js" | ".mjs" | ".cjs" => "javascript",
        ".jsx" => "jsx",
        ".ts" | ".tsx" | ".mts" | ".cts" => "typescript",
        // Python 系
        ".py" | ".pyx" | ".pyi" | ".pyw" => "python",
        // C / C++ 系
        ".c" => "c",
        ".cpp" | ".cxx" | ".cc" => "cpp",
        ".h" => "c",
        ".hpp" | ".hxx" => "cpp",
        // 其余语言
        ".rs" => "rust",
        ".go" => "go",
        ".rb" => "ruby",
        ".php" => "php",
        // Shell 脚本(BashPlugin 以 bash 文法解析 .zsh)
        ".sh" | ".bash" | ".zsh" => "bash",
        ".kt" | ".kts" => "kotlin",
        ".swift" | ".swiftinterface" => "swift",
        ".cs" => "csharp",
        ".vb" => "vbnet",
        ".fs" => "fsharp",
        ".scala" => "scala",
        ".clj" => "clojure",
        ".hs" => "haskell",
        ".ml" => "ocaml",
        ".lua" => "lua",
        ".pl" => "perl",
        ".r" => "r",
        ".m" => "objc",
        ".dart" => "dart",
        ".elm" => "elm",
        // Markdown 系
        ".md" | ".markdown" | ".mdown" | ".mkd" | ".mkdn" | ".mdx" => "markdown",
        // HTML 系
        ".html" | ".htm" | ".xhtml" => "html",
        // CSS 系
        ".css" | ".scss" | ".sass" | ".less" => "css",
        // SQL 系
        ".sql" => "sql",
        // JSON 系
        ".json" | ".jsonc" | ".json5" => "json",
        // YAML 系
        ".yaml" | ".yml" => "yaml",
        _ => return None,
    })
}

/// `detect_language_from_file`:扩展名检测语言;未知/失败返回 `None`(即 Python 侧 "unknown")。
fn detect_language_from_file(file_path: &str) -> Option<String> {
    if file_path.is_empty() {
        return None;
    }
    let extension = path_suffix_lower(file_path);
    let language = extension_language(&extension)?;
    if language.trim().is_empty() {
        return None;
    }
    Some(language.to_string())
}

/// M14:单文件响应回显 `language: <detected>`。
///
/// 跳过规则:已有非空且非 unknown 的 language;无 file_path 可探测(回退 arguments 参数);
/// 检测结果为 unknown(保持键缺席,调用方可按 `language is None` 分支)。
fn ensure_language_echo(response: &mut Map<String, Value>, file_path_arg: Option<&str>) {
    if let Some(existing) = response.get("language").and_then(Value::as_str)
        && !existing.is_empty()
        && existing != "unknown"
    {
        return;
    }
    let mut path: Option<&str> = response
        .get("file_path")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    if path.is_none() {
        path = file_path_arg.filter(|s| !s.is_empty());
    }
    let Some(path) = path else { return };
    // 语言检测尽力而为;失败不写键
    if let Some(detected) = detect_language_from_file(path) {
        response.insert("language".to_string(), json!(detected));
    }
}

/// `_verdict_suffix`:无标识时 summary_line 的兜底后缀。
///
/// success 类(或缺失)verdict 为 "ok";其余取 verdict 小写并将 `_` 换空格(NOT_FOUND → "not found")。
fn verdict_suffix(response: &Map<String, Value>) -> String {
    let mut verdict = response
        .get("verdict")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    if verdict.is_none() {
        verdict = response
            .get("agent_summary")
            .and_then(Value::as_object)
            .and_then(|summary| summary.get("verdict"))
            .and_then(Value::as_str);
    }
    match verdict {
        Some(v) if !SUCCESS_LIKE_VERDICTS.contains(&v) => v.to_lowercase().replace('_', " "),
        _ => "ok".to_string(),
    }
}

/// `_populate_summary_line`:镜像 agent_summary.summary_line → 顶层,双双缺失时按标识合成。
fn populate_summary_line(
    response: &mut Map<String, Value>,
    tool_name: &str,
    file_path_arg: Option<&str>,
) -> String {
    let current = response
        .get("summary_line")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    if current.is_none() {
        let candidate = response
            .get("agent_summary")
            .and_then(Value::as_object)
            .and_then(|summary| summary.get("summary_line"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(candidate) = candidate {
            response.insert("summary_line".to_string(), json!(candidate.clone()));
            return candidate;
        }
    }
    if let Some(current) = current {
        return current.to_string();
    }
    // 从响应内(仅 str 值)找最有信息量的标识;再回退请求参数的 file_path
    let mut identifier_value: Option<String> = None;
    for key in IDENTIFIER_FIELDS {
        if let Some(Value::String(s)) = response.get(key)
            && !s.is_empty()
        {
            identifier_value = Some(s.clone());
            break;
        }
    }
    if identifier_value.is_none()
        && let Some(file_path) = file_path_arg.filter(|s| !s.is_empty())
    {
        identifier_value = Some(file_path.to_string());
    }
    // #672:兜底后缀必须反映 verdict —— WARN/ERROR 上说 "ok" 会误导按 summary_line 分支的 agent
    let synthesized = match identifier_value {
        Some(identifier) => format!("{tool_name}: {identifier}"),
        None => format!("{tool_name}: {}", verdict_suffix(response)),
    };
    response.insert("summary_line".to_string(), json!(synthesized));
    synthesized
}

/// `_populate_agent_summary_block`:确保 agent_summary 为 dict 且镜像 summary_line / next_step。
fn populate_agent_summary_block(
    response: &mut Map<String, Value>,
    summary_line: &str,
) -> Map<String, Value> {
    let mut agent_summary = response
        .get("agent_summary")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    agent_summary
        .entry("summary_line".to_string())
        .or_insert_with(|| json!(summary_line));
    // Wave 1b:顶层 next_step 有值而 agent_summary.next_step 缺失时镜像过去
    if !agent_summary.get("next_step").is_some_and(py_truthy) {
        let top_next = response
            .get("next_step")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        agent_summary.insert("next_step".to_string(), json!(top_next.unwrap_or("")));
    }
    response.insert(
        "agent_summary".to_string(),
        Value::Object(agent_summary.clone()),
    );
    agent_summary
}

/// `_mirror_verdict`(M10):顶层与 agent_summary 的 verdict 单侧设置时互相镜像;
/// 占位 `"n/a"` 视为未设置;双侧真值不同则保留(有意分歧)。
fn mirror_verdict(response: &mut Map<String, Value>, agent_summary: &mut Map<String, Value>) {
    let top = real_verdict(response.get("verdict"));
    let agent = real_verdict(agent_summary.get("verdict"));
    if top.is_some() && agent.is_none() {
        agent_summary.insert("verdict".to_string(), json!(top));
    } else if agent.is_some() && top.is_none() {
        response.insert("verdict".to_string(), json!(agent));
    }
}

/// `error_recovery.ensure_canonical_success_envelope(tool_name, payload)`。
///
/// 成功路径补全:K12(回显 `file_path`/`source_file` 归一化)、M14(单文件响应回显
/// `language`)、M10(verdict 顶层与 agent_summary 镜像,兜底 `agent_summary.verdict = "n/a"`)。
/// 对照 fixture 的 `k12_path_normalization` 与 `m14_language_echo`。
pub fn ensure_canonical_success_envelope(
    payload: &Value,
    tool_name: &str,
    file_path: Option<&str>,
) -> Value {
    let Some(mut response) = payload.as_object().cloned() else {
        return payload.clone();
    };
    if response.get("success").and_then(Value::as_bool) == Some(false) {
        // 错误路径走 ensure_canonical_error_envelope
        return Value::Object(response);
    }
    // K12:./X 与 X 字节一致(下游去重/缓存/展示)
    normalize_echoed_file_path(&mut response);
    // M14:单文件工具回显 language
    ensure_language_echo(&mut response, file_path);
    let summary_line_value = populate_summary_line(&mut response, tool_name, file_path);
    let mut agent_summary = populate_agent_summary_block(&mut response, &summary_line_value);
    // M10:verdict 顶层与 agent_summary 镜像
    mirror_verdict(&mut response, &mut agent_summary);
    // 最终兜底:两侧都没设 verdict 时填 "n/a" 保持信封形状稳定
    agent_summary
        .entry("verdict".to_string())
        .or_insert_with(|| json!("n/a"));
    response.insert("agent_summary".to_string(), Value::Object(agent_summary));
    Value::Object(response)
}

/// CLI 结构化输出(`--structure --output-format json` 路径)。
///
/// 信封契约:顶层含 `success`/`summary_line`/`verdict`/`agent_summary` 4 键
/// (`_CLI_ENVELOPE_KEYS`),`agent_summary` 含 `summary_line`/`verdict` 2 键,
/// 顶层 `verdict` 必须镜像 `agent_summary.verdict`。
/// 对照 fixture `cli/cli_outputs.json` 的 `structure` case(语料:`tests/golden/corpus_python.py`)。
pub fn cli_structure_json(
    // `file_path` 留给单元 3 的 python_plugin AST 抽取;当前 todo!() 桩尚不消费该参数,
    // 故在参数粒度(最小范围)显式豁免 unused_variables。
    #[allow(unused_variables)] file_path: &str,
) -> Result<Value, String> {
    todo!("Stage 2-3: cli_structure_json requires python_plugin AST extraction (Unit 3)")
}

// ---------- 单元测试:py_repr_str / py_repr 与 CPython 3.12 repr 逐字节对照 ----------

#[cfg(test)]
mod repr_tests {
    use super::*;

    /// 表驱动样例:每对(输入, 期望值)中的期望值均逐字节取自
    /// `/tmp/tsa-v312-venv/bin/python -c "print(repr(...))"`
    /// (CPython 3.12.16,unicodedata 15.0.0)的真实 `repr()` 输出,
    /// 覆盖反斜杠、单双引号、`\n`、`\r`、`\t`、`\r\n`、`\x00`、`\x0b`、`\x1b`、`\x7f`、
    /// U+0080..U+00A0 段、行分隔符 U+2028/U+2029、零宽/格式控制字符、私有区、
    /// 未赋值平面、中文、组合字符、emoji 及混合样例。
    #[test]
    fn py_repr_str_matches_cpython_312_samples() {
        const CASES: &[(&str, &str)] = &[
            ("back\\slash", "'back\\\\slash'"),
            ("it's", "\"it's\""),
            ("say \"hi\"", "'say \"hi\"'"),
            ("it's \"q\"", "'it\\'s \"q\"'"),
            ("a\nb", "'a\\nb'"),
            ("a\rb", "'a\\rb'"),
            ("a\tb", "'a\\tb'"),
            ("crlf\r\nend", "'crlf\\r\\nend'"),
            ("\u{0}nul", "'\\x00nul'"),
            ("\u{b}vt\u{c}ff", "'\\x0bvt\\x0cff'"),
            ("\u{1b}esc", "'\\x1besc'"),
            ("\u{7f}del", "'\\x7fdel'"),
            ("\u{85}", "'\\x85'"),
            ("\u{a0}", "'\\xa0'"),
            (
                "\u{2028}\u{2029}中国\u{2009}中文",
                "'\\u2028\\u2029中国\\u2009中文'",
            ),
            ("\u{200b}", "'\\u200b'"),
            ("\u{feff}", "'\\ufeff'"),
            ("\u{e000}", "'\\ue000'"),
            ("\u{80}", "'\\x80'"),
            ("\u{80}\u{9f}\u{a0}\u{80}", "'\\x80\\x9f\\xa0\\x80'"),
            ("\u{10ffff}", "'\\U0010ffff'"),
            ("😀emoji", "'😀emoji'"),
            ("a'b\nc\\d\"e", "'a\\'b\\nc\\\\d\"e'"),
            ("", "''"),
            (" ", "' '"),
            ("plain", "'plain'"),
            ("'", "\"'\""),
            ("\"", "'\"'"),
            ("'\"", "'\\'\"'"),
            ("\"'", "'\"\\''"),
            (
                "\u{0}\u{1}\u{8}\u{b}\u{c}\u{e}\u{1f}\u{7f}",
                "'\\x00\\x01\\x08\\x0b\\x0c\\x0e\\x1f\\x7f'",
            ),
            ("\u{1680}\u{3000}", "'\\u1680\\u3000'"),
            ("é", "'é'"),
            ("\u{f8ff}", "'\\uf8ff'"),
            ("אב", "'אב'"),
        ];
        for (input, expected) in CASES {
            assert_eq!(py_repr_str(input), *expected, "input: {input:?}");
        }
    }

    /// 外层引号选择:含 `'` 且不含 `"` 时用 `"` 包裹;否则用 `'` 包裹且仅转义 `'`。
    #[test]
    fn quote_selection_and_escaping() {
        // 仅含单引号 → 双引号包裹,单引号原样
        assert_eq!(py_repr_str("it's"), "\"it's\"");
        // 仅含双引号 → 单引号包裹,双引号原样(不转义另一种引号)
        assert_eq!(py_repr_str("say \"hi\""), "'say \"hi\"'");
        // 两者兼有 → 单引号包裹且仅转义单引号
        assert_eq!(py_repr_str("it's \"q\""), "'it\\'s \"q\"'");
    }

    /// ASCII 控制字符:`\t`/`\n`/`\r` 用短名,其余(`< 0x20` 与 `0x7f`)用 `\xNN`。
    #[test]
    fn ascii_control_characters_use_named_or_hex_escapes() {
        assert_eq!(py_repr_str("\t\n\r"), "'\\t\\n\\r'");
        assert_eq!(
            py_repr_str("\u{0}\u{b}\u{c}\u{1b}\u{7f}"),
            "'\\x00\\x0b\\x0c\\x1b\\x7f'"
        );
        // 可打印 ASCII(含空格与 `~`)原样输出
        assert_eq!(py_repr_str(" ~"), "' ~'");
    }

    /// 非 ASCII 段按可打印性与所在平面转义:U+0080..U+00A0 段用 `\xNN`,
    /// Zl/Zp/Cf/Zs 等不可打印 BMP 字符用 `\uNNNN`,补充平面不可打印字符用 `\UNNNNNNNN`,
    /// 可打印非 ASCII(中文/emoji/组合字符)原样保留。
    #[test]
    fn non_ascii_follows_printability_by_plane() {
        // U+0085(NEL, Cc)、U+00A0(NBSP, Zs)、U+009F、U+0080 均落在 `< U+0100` 档
        assert_eq!(
            py_repr_str("\u{80}\u{85}\u{9f}\u{a0}"),
            "'\\x80\\x85\\x9f\\xa0'"
        );
        // 零宽空格 / 行分隔符 / 段分隔符 / BOM(Cf/Zl/Zp)
        assert_eq!(
            py_repr_str("\u{200b}\u{2028}\u{2029}\u{feff}"),
            "'\\u200b\\u2028\\u2029\\ufeff'"
        );
        // 私有使用区(Co)与未赋值平面末端(Cn)
        assert_eq!(py_repr_str("\u{e000}\u{f8ff}"), "'\\ue000\\uf8ff'");
        assert_eq!(py_repr_str("\u{10ffff}"), "'\\U0010ffff'");
        // 可打印非 ASCII 原样保留(中文、emoji、U+0301 组合尖音符号)
        assert_eq!(py_repr_str("中文😀"), "'中文😀'");
        assert_eq!(py_repr_str("e\u{301}"), "'e\u{301}'");
    }

    /// `py_repr` 标量与容器形态(True/False/None/数字/列表/字典)与 Python 一致。
    #[test]
    fn py_repr_scalars_and_containers_match_python() {
        assert_eq!(py_repr(&json!(true)), "True");
        assert_eq!(py_repr(&json!(false)), "False");
        assert_eq!(py_repr(&json!(null)), "None");
        assert_eq!(py_repr(&json!(42)), "42");
        assert_eq!(py_repr(&json!(-1)), "-1");
        assert_eq!(py_repr(&json!(1.5)), "1.5");
        assert_eq!(py_repr(&json!("a'b")), "\"a'b\"");
        // 列表元素间 `, ` 分隔,与 Python 逐字一致
        assert_eq!(py_repr(&json!(["x", "y"])), "['x', 'y']");
        // 字典键用 py_repr_str 包裹(dict 形态为近似实现,键序按 JSON 出现序)
        assert_eq!(py_repr(&json!({"k": 1})), "{'k': 1}");
    }

    /// 不可打印区间表自身必须升序且互不相交,否则二分判定失效。
    #[test]
    fn non_printable_ranges_are_sorted_and_disjoint() {
        for pair in NON_PRINTABLE_RANGES.windows(2) {
            assert!(
                pair[0].1 < pair[1].0,
                "区间重叠或乱序: (0x{:x}, 0x{:x}) 之后紧跟 (0x{:x}, 0x{:x})",
                pair[0].0,
                pair[0].1,
                pair[1].0,
                pair[1].1
            );
        }
    }
}
