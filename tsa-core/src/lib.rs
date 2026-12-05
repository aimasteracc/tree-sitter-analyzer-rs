//! tsa-core —— tree-sitter-analyzer Rust 改写核心 crate(SPEC §4.3 / §5.2)。
//!
//! 本 crate 承载三块核心表面:envelope(JSON 信封契约)、facade 分发(MCP 工具
//! 门面)与 python_plugin(Python 语言插件)。阶段 2 当前进度:`envelope` 契约
//! (12/13)与 `facade` 分发骨架(9/11)已实装,键序、错误消息与 reason 码闭集
//! 均与 Python v3.1.2 逐字节对齐;其余部分——`cli_structure_json`(依赖单元 3
//! 的 python_plugin AST 抽取)、需要真实源码解析/执行体的 facade 动作
//! (`structure.analyze` / `structure.outline` / `structure.read` / 旧名转发等)
//! 以及 `python_plugin` 模块整体——保持 `todo!()` 留待单元 3 实现。
//!
//! `tests/` 下的契约测试以 `fixtures/`(PyPI v3.1.2 真实输出的规范化 JSON)为
//! 黄金对照;进展由 `tools/check_contract_status.py` 与
//! `tools/pending-contract-tests.txt` 守卫:pending 清单上的测试必须且只能因
//! 未实现而红,清单外的测试必须全绿。
//!
//! 依赖 `serde_json` 的 `preserve_order` 特性:信封键序是逐字节对照的一部分。
//!
//! 注释语言规范:本 crate 内注释一律使用中文(AGENTS.md 2026-09-05 裁决)。

pub mod envelope;
pub mod facade;
pub mod python_plugin;
