"""
正确的许可证侵权检测工作流
Correct License Infringement Detection Workflow

正确的流程：
1. 许可证检测
2. 代码克隆检测（[STAR] 前置执行）
3. 场景识别（[STAR] 基于克隆检测结果）
4. 多场景并行处理（Agent推理、证据收集）
5. 置信度计算
6. 汇总判定

作者：[你的名字]
日期：2025
"""

import os
import json
from pathlib import Path
from typing import List, Dict, Tuple, Optional
from dataclasses import dataclass

# 导入原有组件（同在core目录）
# [STAR] 已移除 LicenseDetectionTools，统一使用增强工具
try:
    from .license_detection_agent import (
        RuleEngine, RuleManager,
        ReActAgent, Tool, ConfidenceCalculator, EvidenceGraphBuilder,
        ReportGenerator, LicenseType, ReuseScenario,
        InfringementResult, EvidenceNode
    )
except ImportError:
    try:
        from license_detection_agent import (
            RuleEngine, RuleManager,
            ReActAgent, Tool, ConfidenceCalculator, EvidenceGraphBuilder,
            ReportGenerator, LicenseType, ReuseScenario,
            InfringementResult, EvidenceNode
        )
    except ImportError:
        # 如果都失败，设置占位符
        RuleEngine = None
        RuleManager = None
        ReActAgent = None
        Tool = None
        ConfidenceCalculator = None
        EvidenceGraphBuilder = None
        ReportGenerator = None
        LicenseType = None
        ReuseScenario = None
        InfringementResult = None
        EvidenceNode = None

# 导入 ScanCode 和增强工具
try:
    from .scancode_wrapper import ScanCodeWrapper
    from .enhanced_detection_tools import create_enhanced_tools
except ImportError:
    try:
        from scancode_wrapper import ScanCodeWrapper
        from enhanced_detection_tools import create_enhanced_tools
    except ImportError:
        ScanCodeWrapper = None
        create_enhanced_tools = None

# 导入 SourcererCC 代码克隆检测工具
try:
    from .sourcerercc_wrapper import SourcererCCWrapper
except ImportError:
    try:
        from sourcerercc_wrapper import SourcererCCWrapper
    except ImportError:
        SourcererCCWrapper = None


class EnhancedRuleEngine(RuleEngine):
    """
    增强的规则引擎 - 支持基于代码克隆检测的场景识别
    """

    def identify_scenarios_with_clones(
        self,
        license_type: LicenseType,
        clone_results: dict
    ) -> List[Tuple[ReuseScenario, str]]:
        """
        基于代码克隆检测结果识别代码复用场景

        [STAR] 关键改进：场景识别利用代码克隆检测结果

        参数:
            license_type: 许可证类型
            clone_results: 代码克隆检测结果

        返回:
            场景列表，可能包含多个场景
            格式: [(场景, 说明), ...]
        """
        scenarios = []
        explanations = []

        # 1. 检测源代码片段复用（基于代码克隆）
        if clone_results.get("success") and clone_results.get("summary", {}).get("high_similarity_clones", 0) > 0:
            scenarios.append(ReuseScenario.SOURCE_CODE_FRAGMENT)
            high_sim_count = clone_results["summary"]["high_similarity_clones"]
            threshold = clone_results.get("threshold", 0.8)
            explanations.append(
                f"检测到{high_sim_count}个高相似度代码克隆(≥{threshold*100}%)，"
                f"表明存在源代码片段/算法复用"
            )

        # 2. 检测依赖库复用
        dep_files = ["requirements.txt", "package.json", "pom.xml", "go.mod", "Cargo.toml"]
        has_dependencies = any((self.project_dir / f).exists() for f in dep_files)
        if has_dependencies:
            scenarios.append(ReuseScenario.DEPENDENCY_LIBRARY)
            explanations.append("发现依赖包管理文件，可能存在依赖库/组件复用")

        # 3. 检测静态链接
        has_static = self._check_static_linking()
        if has_static:
            scenarios.append(ReuseScenario.STATIC_LINKING)
            explanations.append("检测到静态链接迹象（构建脚本或.a/.lib文件）")

        # 4. 检测动态链接
        has_dynamic = self._check_dynamic_linking()
        if has_dynamic and not has_static:
            scenarios.append(ReuseScenario.DYNAMIC_LINKING)
            explanations.append("检测到动态链接迹象（.so/.dll文件）")

        # 5. 检测二进制聚合分发
        has_binary = self._check_binary_files()
        if has_binary:
            scenarios.append(ReuseScenario.BINARY_AGGREGATE)
            explanations.append("发现二进制文件分发")

        # 如果没有检测到任何场景，返回未知
        if not scenarios:
            return [(ReuseScenario.UNKNOWN, "无法确定代码复用场景")]

        return list(zip(scenarios, explanations))

    def identify_scenarios_with_scancode(
        self,
        license_type: LicenseType,
        scancode_results: dict
    ) -> List[Tuple[ReuseScenario, str]]:
        """
        基于 ScanCode 结果识别代码复用场景

        [STAR] 关键改进：使用真实的 ScanCode 数据进行场景识别

        参数:
            license_type: 许可证类型
            scancode_results: ScanCode 扫描结果

        返回:
            场景列表，可能包含多个场景
            格式: [(场景, 说明), ...]
        """
        scenarios = []
        explanations = []

        # 1. 检测源代码片段复用（基于外部版权声明）
        external_copyrights = scancode_results.get("external_copyrights", {})
        if external_copyrights:
            scenarios.append(ReuseScenario.SOURCE_CODE_FRAGMENT)
            # 获取前3个外部版权来源
            companies = list(external_copyrights.keys())[:3]
            total_files = sum(len(files) for files in external_copyrights.values())
            explanations.append(
                f"检测到外部版权声明: {', '.join(companies)} "
                f"（共{total_files}个文件），表明存在源代码片段/算法复用"
            )

        # 2. 检测依赖库复用（基于 dependencies）
        stats = scancode_results.get("statistics", {})
        if stats.get("total_dependencies", 0) > 0:
            scenarios.append(ReuseScenario.DEPENDENCY_LIBRARY)
            dep_count = stats["total_dependencies"]
            copyleft_count = stats.get("copyleft_count", 0)
            explanations.append(
                f"检测到 {dep_count} 个依赖包"
                + (f"，其中 {copyleft_count} 个是 copyleft 许可证" if copyleft_count > 0 else "")
            )

        # 3. 检测许可证冲突（文件许可证与项目许可证不一致）
        license_mismatches = scancode_results.get("license_mismatches", [])
        if license_mismatches:
            scenarios.append(ReuseScenario.SOURCE_CODE_FRAGMENT)
            explanations.append(
                f"检测到 {len(license_mismatches)} 个文件的许可证与项目许可证不一致，"
                f"可能存在许可证冲突"
            )

        # 4. 检测缺少版权声明的文件
        files_without_copyrights = scancode_results.get("files_without_copyrights", 0)
        total_files = stats.get("total_files", 0)
        if total_files > 0 and files_without_copyrights > 0:
            missing_ratio = files_without_copyrights / total_files
            if missing_ratio > 0.5:  # 超过50%文件缺少版权
                scenarios.append(ReuseScenario.SOURCE_CODE_FRAGMENT)
                explanations.append(
                    f"{files_without_copyrights}/{total_files} 个文件缺少版权声明 "
                    f"({missing_ratio:.1%})，可能存在版权声明删除问题"
                )

        # 5. 保留原有的静态/动态链接检测
        has_static = self._check_static_linking()
        if has_static:
            scenarios.append(ReuseScenario.STATIC_LINKING)
            explanations.append("检测到静态链接迹象（构建脚本或.a/.lib文件）")

        has_dynamic = self._check_dynamic_linking()
        if has_dynamic and not has_static:
            scenarios.append(ReuseScenario.DYNAMIC_LINKING)
            explanations.append("检测到动态链接迹象（.so/.dll文件）")

        # 6. 检测二进制聚合分发
        has_binary = self._check_binary_files()
        if has_binary:
            scenarios.append(ReuseScenario.BINARY_AGGREGATE)
            explanations.append("发现二进制文件分发")

        # 如果没有检测到任何场景，返回未知
        if not scenarios:
            return [(ReuseScenario.UNKNOWN, "无法确定代码复用场景")]

        return list(zip(scenarios, explanations))


class CorrectLicenseDetectionWorkflow:
    """
    正确的许可证检测工作流

    正确流程：
    1. 许可证检测
    2. 代码克隆检测（[STAR] 前置执行）
    3. 场景识别（[STAR] 基于克隆检测）
    4. 多场景并行处理
    5. 汇总判定
    """

    def __init__(
        self,
        project_dir: str,
        rule_file: str = None,
        model: str = None,
        api_base: str = None,
        api_key: str = None
    ):
        # 设置默认规则文件路径
        if rule_file is None:
            rule_file = str(Path(__file__).parent / "rules_enhanced.json")

        self.project_dir = Path(project_dir).absolute()
        self.rule_manager = RuleManager(rule_file)
        self.rule_engine = EnhancedRuleEngine(str(self.project_dir))

        # 加载环境变量
        from dotenv import load_dotenv
        load_dotenv()

        # 设置模型（优先级：参数 > 环境变量 > 默认值）
        if model is None:
            model = os.getenv("LLM_MODEL", "llama3")
        self.model = model

        # 设置API Base（优先级：参数 > 环境变量 > 默认值）
        if api_base is None:
            # 按优先级读取环境变量：智谱AI > OpenAI > Ollama
            api_base = (os.getenv("ZHIPU_API_BASE") or
                       os.getenv("OPENAI_API_BASE") or
                       os.getenv("OLLAMA_API_BASE", "http://localhost:11434"))
        self.api_base = api_base

        # 设置API Key（优先级：参数 > 环境变量）
        if api_key is None:
            # 按优先级读取环境变量：智谱AI > OpenAI
            api_key = os.getenv("ZHIPU_API_KEY") or os.getenv("OPENAI_API_KEY")
        self.api_key = api_key

        # ScanCode 包装器
        self.scancode_wrapper = ScanCodeWrapper()
        self.use_enhanced_tools = True  # 标志位：控制是否使用增强工具

        # SourcererCC 代码克隆检测包装器（可选）
        self.sourcerercc_wrapper = None
        if SourcererCCWrapper is not None:
            try:
                default_db_dir = str(Path(__file__).parent.parent / "clone_database")
                sourcerercc_dir = r"E:\BiShe\SourcererCC-master"
                if Path(sourcerercc_dir).exists() and Path(default_db_dir).exists():
                    self.sourcerercc_wrapper = SourcererCCWrapper(
                        sourcerercc_dir=sourcerercc_dir,
                        db_dir=default_db_dir
                    )
                    print(f"| [SourcererCC] 初始化成功，数据库: {default_db_dir}")
            except Exception as e:
                print(f"| [SourcererCC] 初始化失败（不影响其他功能）: {e}")
                self.sourcerercc_wrapper = None

        # [P3] 全局证据池：避免场景间重复调用工具
        self.global_evidence_pool = {
            "tool_results": {},  # {tool_name: result}
            "tool_call_count": {},  # {tool_name: call_count}
            "evidence_summary": []  # [{tool, value, confidence, ...}]
        }

        # 初始化LLM客户端
        self.client = None
        self.has_llm = False

        try:
            from openai import OpenAI

            # 使用已配置的 api_base 和 api_key
            self.client = OpenAI(
                base_url=self.api_base,
                api_key=self.api_key or "ollama"
            )
            self.has_llm = True
        except Exception as e:
            self.client = None
            self.has_llm = False
            print(f"Warning: LLM client initialization failed: {e}")
            print(f"   Will use simplified mode")

    def run(self, use_agent: bool = True, force_rescan: bool = False) -> Dict:
        """
        运行正确的检测流程

        参数:
            use_agent: 是否使用Agent（False则使用简化模式）
            force_rescan: 强制重新扫描（默认 False，使用缓存）
        """
        self._print_header()

        # ============================================================
        # 步骤1: 许可证检测
        # ============================================================
        self._print_step_header(1, "许可证类型识别")

        license_type, license_details = self.rule_engine.identify_license()
        print(f"| Result: {license_type.value}")
        print(f"| Details: {license_details}")
        print("-"*70)

        if license_type == LicenseType.UNKNOWN:
            print("\nWarning: License type unknown, performing universal compliance check")
            return self._universal_detection()

        # ============================================================
        # 步骤2: ScanCode 扫描（[STAR] 前置执行，智能缓存）
        # ============================================================
        self._print_step_header(2, "ScanCode 扫描（智能缓存）")

        scancode_results = self._run_scancode_scan(force_rescan=force_rescan)

        if scancode_results.get("success"):
            stats = scancode_results.get("statistics", {})
            print(f"│ Total Files: {stats.get('total_files', 0)}")
            print(f"│ Files with Licenses: {stats.get('files_with_licenses', 0)}")
            print(f"│ Files with Copyrights: {stats.get('files_with_copyrights', 0)}")
            print(f"│ Dependencies: {stats.get('total_dependencies', 0)}")

            external_copyrights = scancode_results.get("external_copyrights", {})
            if external_copyrights:
                print(f"│")
                print(f"│ External Copyrights Detected:")
                for company, files in list(external_copyrights.items())[:5]:
                    print(f"│   - {company}: {len(files)} files")

            license_mismatches = scancode_results.get("license_mismatches", [])
            if license_mismatches:
                print(f"│")
                print(f"│ License Mismatches: {len(license_mismatches)} files")
                for mismatch in license_mismatches[:3]:
                    print(f"│   - {mismatch['path']}: {mismatch['file_license']} vs {mismatch['project_license']}")

            print("└" + "─"*68)
        else:
            print(f"│ Warning: ScanCode scan not fully successful")
            print(f"│ Details: {scancode_results.get('error', 'Unknown')}")
            print("└" + "─"*68)

        # ============================================================
        # 步骤2.5: 代码克隆检测（纯 Python，Type-1/2/3）
        # ============================================================
        clone_results = None
        if self.sourcerercc_wrapper and self.sourcerercc_wrapper.is_available():
            self._print_step_header("2.5", "代码克隆检测（Type-1/2/3）")
            try:
                clone_results = self.sourcerercc_wrapper.detect(str(self.project_dir))
                if clone_results and clone_results.get("has_clones"):
                    total = clone_results["total_clone_pairs"]
                    summary = clone_results.get("summary", {})
                    copyleft = summary.get("copyleft_clone_count", 0)
                    print(f"│ [WARNING] 检测到 {total} 个克隆代码对（copyleft: {copyleft}）")
                    for pair in clone_results.get("clone_pairs", [])[:5]:
                        print(f"│   - {pair['query_file']} <-> {pair['matched_project']} "
                              f"({pair['matched_license']}, sim={pair['similarity']})")
                else:
                    print(f"│ [OK] 未检测到代码克隆")
                print("└" + "─"*68)
            except Exception as e:
                print(f"│ [WARNING] 克隆检测失败（不影响后续流程）: {e}")
                print("└" + "─"*68)
                clone_results = None

        # ============================================================
        # 步骤3: 场景识别（ScanCode + Clone + Agent）
        # ============================================================
        self._print_step_header(3, "代码复用场景识别（ScanCode + Clone + Agent）")

        # 3.1 ScanCode + Clone 识别场景
        print(f"| [INFO] ScanCode + Clone 识别场景...")
        scenarios = self.rule_engine.identify_scenarios_with_scancode(
            license_type,
            scancode_results
        )

        # 3.1.1 克隆检测补充场景识别
        if clone_results and clone_results.get("has_clones"):
            summary = clone_results.get("summary", {})
            copyleft_count = summary.get("copyleft_clone_count", 0)
            total = clone_results.get("total_clone_pairs", 0)
            by_license = summary.get("by_license", {})
            license_str = ", ".join(f"{lic}: {cnt}" for lic, cnt in by_license.items())

            existing_types = {s[0] for s in scenarios}
            if ReuseScenario.SOURCE_CODE_FRAGMENT not in existing_types:
                scenarios.append((
                    ReuseScenario.SOURCE_CODE_FRAGMENT,
                    f"克隆检测发现 {total} 个代码克隆（许可证分布: {license_str}）"
                ))
            else:
                # 补充到已有的 SOURCE_CODE_FRAGMENT 场景说明
                for i, (s, e) in enumerate(scenarios):
                    if s == ReuseScenario.SOURCE_CODE_FRAGMENT:
                        scenarios[i] = (s, e + f"；克隆检测额外发现 {total} 个克隆（{license_str}）")
                        break

            print(f"│ [CLONE] 克隆检测补充: {total} 个克隆（copyleft: {copyleft_count}）")

        print(f"| [SCANO] ScanCode识别到 {len(scenarios)} 个场景:")
        for i, (scenario, explanation) in enumerate(scenarios, 1):
            print(f"│")
            print(f"│  [{i}] {scenario.value}")
            print(f"│      {explanation}")

        # 3.2 Agent识别更多场景（如果启用）
        if use_agent and self.has_llm:
            print(f"│")
            print(f"| [INFO] Agent识别更多场景...")

            agent_scenarios = self._identify_scenarios_with_agent(
                license_type,
                scenarios  # 已识别的场景
            )

            if agent_scenarios:
                # 合并场景，去重
                existing_scenario_types = {s[0] for s in scenarios}
                for scenario_tuple in agent_scenarios:
                    if scenario_tuple[0] not in existing_scenario_types:
                        scenarios.append(scenario_tuple)
                        print(f"│")
                        print(f"│  [AGENT] 发现新场景: {scenario_tuple[0].value}")
                        print(f"│          {scenario_tuple[1]}")

        print(f"│")
        print(f"| [TOTAL] 共识别到 {len(scenarios)} 个代码复用场景")
        print("└" + "─"*68)

        # ============================================================
        # 步骤4: 多场景并行处理
        # ============================================================
        print("\n" + "="*70)
        print(" Step 4: 多场景并行处理")
        print("="*70 + "\n")

        all_infringement_results = []
        all_scenarios_info = []

        # [FIX] 预注入 ScanCode 关键结论到全局证据池，避免场景1 Agent 重复检查
        self._pre_inject_scancode_conclusions(scancode_results)

        # 预注入克隆检测结论到全局证据池
        if clone_results and clone_results.get("has_clones"):
            self._pre_inject_clone_conclusions(clone_results)

        for idx, (scenario, explanation) in enumerate(scenarios, 1):
            # 显示场景处理进度
            print(f"┌─ 场景 {idx}/{len(scenarios)} ──────────────────────────────────────────────")
            print(f"| [TYPE] 场景: {scenario.value}")
            print(f"| [DESC] 说明: {explanation}")
            print("├" + "─"*68)

            # 4.1 获取该场景的规则
            scenario_id = self._map_scenario_to_id(license_type, scenario)
            infringement_pairs = self.rule_manager.get_infringement_pairs(
                license_type.value,
                scenario_id
            )

            print(f"| [OK] 场景ID: {scenario_id}")

            # 4.1.1 scenario_verification: 用工具验证该场景是否真正成立
            scenario_verified = True  # 默认通过
            scenario_obj = None
            all_scenarios = self.rule_manager.get_scenarios(license_type.value)
            for s in all_scenarios:
                if s.get("scenarioid") == scenario_id:
                    scenario_obj = s
                    break

            verification = scenario_obj.get("scenario_verification") if scenario_obj else None
            if verification and verification.get("checks"):
                print(f"| [VERIFY] 执行场景验证...")
                scenario_verified = self._verify_scenario(verification)
                if not scenario_verified:
                    print(f"| [SKIP] 场景验证未通过，跳过该场景的侵权检测")
                    print("└" + "─"*68 + "\n")
                    continue
                print(f"| [OK] 场景验证通过")
            elif verification is None and scenario_obj:
                # 规则中没有 scenario_verification（旧格式），仍然继续
                print(f"| [INFO] 规则未提供场景验证条件，跳过验证步骤")

            print(f"| [OK] 找到 {len(infringement_pairs)} 个侵权行为规则")

            if not infringement_pairs:
                print(f"| [!]  未找到该场景的侵权规则，跳过")
                print("└" + "─"*68 + "\n")
                continue

            # 4.2 收集证据
            print(f"| [PROGRESS] 正在收集证据...")
            scenario_result = self._collect_evidences_for_scenario(
                scenario,
                infringement_pairs,
                use_agent,
                scancode_results,  # [P1] 传入ScanCode结果
                idx  # [P3] 传入场景索引，用于注入全局证据池
            )

            # [FIX] 适配新返回格式 {"evidences": [...], "gate_failed_ids": set(...)}
            if isinstance(scenario_result, dict):
                collected_evidences = scenario_result["evidences"]
                gate_failed_ids = scenario_result.get("gate_failed_ids", set())
            else:
                # 兼容旧格式
                collected_evidences = scenario_result
                gate_failed_ids = set()

            # [P3] 将收集到的证据添加到全局证据池
            for ev in collected_evidences:
                tool_used = ev.get("tool_used", "")
                if tool_used:
                    # 防御式编程：检查并修复类型错误
                    if tool_used not in self.global_evidence_pool["tool_results"]:
                        self.global_evidence_pool["tool_results"][tool_used] = []
                        self.global_evidence_pool["tool_call_count"][tool_used] = 0
                    else:
                        # 如果已存在但不是列表，转换为列表
                        target = self.global_evidence_pool["tool_results"][tool_used]
                        if not isinstance(target, list):
                            # 如果之前被错误存成了字符串或其他类型，强行转换
                            print(f"| [WARNING] 工具 {tool_used} 的结果类型错误 ({type(target).__name__})，正在修复...")
                            self.global_evidence_pool["tool_results"][tool_used] = [target] if target else []

                    # 现在可以安全地append
                    self.global_evidence_pool["tool_results"][tool_used].append(ev)
                    self.global_evidence_pool["tool_call_count"][tool_used] += 1

                    # 添加到证据摘要
                    self.global_evidence_pool["evidence_summary"].append({
                        "tool": tool_used,
                        "evidence_id": ev.get("id", ev.get("evidence_id", "")),
                        "name": ev.get("name", ""),
                        "value": str(ev.get("value", ""))[:100],
                        "confidence": ev.get("confidence", 0.0)
                    })

            print(f"| [OK] 收集到 {len(collected_evidences)} 个证据")

            # 4.3 计算置信度
            calculator = ConfidenceCalculator(self.rule_manager)
            infringement_results = calculator.calculate_infringement_confidence(
                license_type.value,
                scenario_id,
                collected_evidences
            )

            # [FIX] 过滤掉 gate 检查未通过的侵权行为
            if gate_failed_ids:
                before_count = len(infringement_results)
                infringement_results = [
                    r for r in infringement_results
                    if r.infringement_id not in gate_failed_ids
                ]
                skipped_count = before_count - len(infringement_results)
                if skipped_count > 0:
                    print(f"| [GATE] 已过滤 {skipped_count} 个 gate 未通过的侵权行为: {gate_failed_ids}")

            # 显示侵权检测结果
            print(f"│")
            print(f"| [JUDGE]  侵权判定结果:")
            confirmed_count = sum(1 for r in infringement_results if r.status == "confirmed")
            likely_count = sum(1 for r in infringement_results if r.status == "likely")

            print(f"│    - 确认侵权: {confirmed_count} 个")
            print(f"│    - 可能侵权: {likely_count} 个")
            print(f"│    - 总计检查: {len(infringement_results)} 个")

            # 标注场景信息
            for result in infringement_results:
                result.scenario = scenario.value
                result.scenario_explanation = explanation

            all_infringement_results.extend(infringement_results)
            all_scenarios_info.append({
                "scenario": scenario.value,
                "scenario_id": scenario_id,
                "explanation": explanation,
                "infringement_count": len(infringement_results)
            })

            print("└" + "─"*68 + "\n")

        # ============================================================
        # 步骤5: 汇总判定
        # ============================================================
        self._print_step_header(5, "汇总侵权判定")

        # 构建证据图
        graph_builder = EvidenceGraphBuilder()
        evidence_graph = graph_builder.build_graph(all_infringement_results)

        # 保存证据图
        project_name = self.project_dir.name
        graph_json_file = f"evidence_graph_{project_name}_correct.json"
        graph_mermaid_file = f"evidence_graph_{project_name}_correct.mmd"
        graph_builder.save_graph(evidence_graph, graph_json_file)
        graph_builder.save_mermaid(evidence_graph, graph_mermaid_file)

        print(f"| [SAVE] 证据图已保存:")
        print(f"│    - JSON: {graph_json_file}")
        print(f"│    - Mermaid: {graph_mermaid_file}")
        print("└" + "─"*68)

        # 生成报告
        report_generator = ReportGenerator()
        report = report_generator.generate_report(
            license_type,
            scenarios[0][0] if scenarios else ReuseScenario.UNKNOWN,
            all_infringement_results,
            evidence_graph
        )

        # 添加场景信息到报告
        report["scenarios_detected"] = all_scenarios_info
        report["scancode_results"] = scancode_results
        if clone_results:
            report["clone_detection_results"] = clone_results
        report["workflow_type"] = "scancode_flow"

        # 打印最终摘要
        self._print_final_summary(report)

        return report

    def _run_scancode_scan(self, load_existing: str = None, force_rescan: bool = False) -> dict:
        """
        运行 ScanCode 扫描（步骤2）

        [STAR] 这是前置分析步骤，替代代码克隆检测
        [STAR] 智能缓存：只在首次或项目变化时扫描

        Args:
            load_existing: 已存在的扫描结果路径（可选，用于测试）
            force_rescan: 强制重新扫描（默认 False）

        Returns:
            {
                "success": True/False,
                "license": "GPL-3.0-only",
                "statistics": {...},
                "external_copyrights": {...},
                "license_mismatches": [...],
                "scan_performed": True/False  # 是否执行了新的扫描
            }
        """
        try:
            # 确定扫描结果文件的路径
            scan_result_file = os.path.join(str(self.project_dir), "scancode_results.json")

            # 策略1: 优先使用指定的文件（用于测试）
            if load_existing:
                print(f"[INFO] Loading specified scan results: {load_existing}")
                success = self.scancode_wrapper.load_existing_results(load_existing)
                if success:
                    result = self._build_scancode_result_dict(scan_performed=False)
                    return result

            # 策略2: 检查是否已存在扫描结果
            if not force_rescan and os.path.exists(scan_result_file):
                print(f"[INFO] Found existing scan results: {scan_result_file}")
                print(f"[INFO] Loading existing results (use force_rescan=True to rescan)...")

                # 加载已存在的结果
                success = self.scancode_wrapper.load_existing_results(scan_result_file)
                if success:
                    print(f"[OK] Loaded existing scan results (skipping re-scan)")
                    result = self._build_scancode_result_dict(scan_performed=False)
                    return result
                else:
                    print(f"[WARNING] Failed to load existing results, will rescan...")

            # 策略3: 执行新的扫描
            print(f"[INFO] Starting new ScanCode scan...")
            print(f"[INFO] Project: {self.project_dir}")
            print(f"[INFO] Output: {scan_result_file}")

            success = self.scancode_wrapper.scan(str(self.project_dir))

            if not success:
                return {
                    "success": False,
                    "error": "ScanCode scan failed",
                    "statistics": {},
                    "scan_performed": False
                }

            # 获取结果
            result = self._build_scancode_result_dict(scan_performed=True)
            return result

        except Exception as e:
            return {
                "success": False,
                "error": str(e),
                "statistics": {},
                "scan_performed": False
            }

    def _build_scancode_result_dict(self, scan_performed: bool) -> dict:
        """
        构建 ScanCode 结果字典

        Args:
            scan_performed: 是否执行了新的扫描

        Returns:
            ScanCode 结果字典
        """
        return {
            "success": True,
            "license": self.scancode_wrapper.get_project_license(),
            "statistics": self.scancode_wrapper.get_statistics(),
            "external_copyrights": self.scancode_wrapper.find_external_copyrights(),
            "license_mismatches": self.scancode_wrapper.find_license_mismatches(min_score=80.0),
            "files_without_copyrights": len(self.scancode_wrapper.find_files_without_copyrights()),
            "scan_performed": scan_performed
        }

    def _pre_inject_scancode_conclusions(self, scancode_results: dict):
        """将 ScanCode 关键结论预注入全局证据池，避免 Agent 重复检查"""
        if not scancode_results or not scancode_results.get("success"):
            return

        stats = scancode_results.get("statistics", {})

        # 注入二进制文件结论
        has_binaries = stats.get("has_binaries", False)
        binary_data = {
            "tool_used": "check_binary_files",
            "evidence_id": "PRE_SCAN_BINARY_CHECK",
            "name": "二进制文件检测(预扫描)",
            "value": json.dumps({
                "has_binaries": has_binaries,
                "binary_files": stats.get("binary_files", []),
                "count": len(stats.get("binary_files", []))
            }, ensure_ascii=False),
            "confidence": 1.0
        }
        self.global_evidence_pool["tool_results"]["check_binary_files"] = [binary_data]
        self.global_evidence_pool["tool_call_count"]["check_binary_files"] = 1
        self.global_evidence_pool["evidence_summary"].append({
            "tool": "check_binary_files",
            "evidence_id": "PRE_SCAN_BINARY_CHECK",
            "name": "二进制文件检测(预扫描)",
            "value": f"has_binaries={has_binaries}",
            "confidence": 1.0
        })

        # 注入依赖检测结果
        total_deps = stats.get("total_dependencies", 0)
        dep_data = {
            "tool_used": "check_dependencies",
            "evidence_id": "PRE_SCAN_DEPENDENCY_CHECK",
            "name": "依赖检测(预扫描)",
            "value": json.dumps({"total_dependencies": total_deps}, ensure_ascii=False),
            "confidence": 1.0
        }
        self.global_evidence_pool["tool_results"]["check_dependencies"] = [dep_data]
        self.global_evidence_pool["tool_call_count"]["check_dependencies"] = 1
        self.global_evidence_pool["evidence_summary"].append({
            "tool": "check_dependencies",
            "evidence_id": "PRE_SCAN_DEPENDENCY_CHECK",
            "name": "依赖检测(预扫描)",
            "value": f"total_dependencies={total_deps}",
            "confidence": 1.0
        })

        # 注入许可证检测结论
        license_val = scancode_results.get("license")
        if license_val:
            lic_data = {
                "tool_used": "check_license_file",
                "evidence_id": "PRE_SCAN_LICENSE_CHECK",
                "name": "许可证检测(预扫描)",
                "value": license_val,
                "confidence": 1.0
            }
            self.global_evidence_pool["tool_results"]["check_license_file"] = [lic_data]
            self.global_evidence_pool["tool_call_count"]["check_license_file"] = 1
            self.global_evidence_pool["evidence_summary"].append({
                "tool": "check_license_file",
                "evidence_id": "PRE_SCAN_LICENSE_CHECK",
                "name": "许可证检测(预扫描)",
                "value": license_val,
                "confidence": 1.0
            })

        print(f"| [POOL] 预注入 {len(self.global_evidence_pool['evidence_summary'])} 条 ScanCode 结论到全局证据池")

    def _pre_inject_clone_conclusions(self, clone_results: dict):
        """将代码克隆检测结论预注入全局证据池，避免 Agent 重复调用 check_code_clones"""
        if not clone_results or not clone_results.get("has_clones"):
            return

        summary = clone_results.get("summary", {})
        total = clone_results.get("total_clone_pairs", 0)
        copyleft_count = summary.get("copyleft_clone_count", 0)
        by_license = summary.get("by_license", {})

        # 构建克隆详情摘要
        clone_details = []
        for pair in clone_results.get("clone_pairs", []):
            clone_details.append({
                "query_file": pair["query_file"],
                "matched_project": pair["matched_project"],
                "matched_license": pair["matched_license"],
                "is_copyleft": pair["is_copyleft"],
                "similarity": pair["similarity"],
            })

        clone_data = {
            "tool_used": "check_code_clones",
            "evidence_id": "PRE_CLONE_CHECK",
            "name": "代码克隆检测(预扫描)",
            "value": json.dumps({
                "has_clones": True,
                "total_clone_pairs": total,
                "copyleft_clone_count": copyleft_count,
                "has_copyleft_clones": copyleft_count > 0,
                "by_license": by_license,
                "clone_pairs": clone_details,
            }, ensure_ascii=False),
            "confidence": 1.0
        }
        self.global_evidence_pool["tool_results"]["check_code_clones"] = [clone_data]
        self.global_evidence_pool["tool_call_count"]["check_code_clones"] = 1
        self.global_evidence_pool["evidence_summary"].append({
            "tool": "check_code_clones",
            "evidence_id": "PRE_CLONE_CHECK",
            "name": "代码克隆检测(预扫描)",
            "value": f"检测到{total}个克隆（copyleft: {copyleft_count}，许可证分布: {by_license}）",
            "confidence": 1.0
        })

        print(f"| [POOL] 预注入克隆检测结论: {total} 个克隆（copyleft: {copyleft_count}）")

    def _collect_evidences_for_scenario(
        self,
        scenario: ReuseScenario,
        infringement_pairs: list,
        use_agent: bool,
        scancode_results: dict = None,
        scenario_index: int = 1  # [P3] 场景索引，用于注入全局证据池
    ) -> dict:
        """
        为特定场景收集证据

        参数:
            scenario: 代码复用场景
            infringement_pairs: 该场景的侵权行为列表
            use_agent: 是否使用Agent
            scancode_results: ScanCode扫描结果（用于预收集证据）

        返回:
            {"evidences": [...], "gate_failed_ids": set(...)}
        """
        collected_evidences = []
        covered_evidence_ids = set()

        # [P1] 预收集：从ScanCode结果中提取已覆盖的证据
        if scancode_results:
            pre_collected, covered_evidence_ids = self._pre_collect_evidences_from_scancode(
                scancode_results,
                infringement_pairs
            )
            if pre_collected:
                print(f"|  [PRE] 预收集到 {len(pre_collected)} 个证据（来自ScanCode）")
                collected_evidences.extend(pre_collected)

        if use_agent and self.has_llm:
            # 使用Agent收集证据
            try:
                # [STAR] 使用增强工具（Enhanced Detection Tools）
                # 创建增强工具字典
                enhanced_tools = create_enhanced_tools(
                    self.scancode_wrapper if self.scancode_wrapper.is_available() else None,
                    str(self.project_dir),
                    self.sourcerercc_wrapper
                )
                # [FIX] 使用绝对导入，避免相对导入在非包模式下失败
                try:
                    from .enhanced_detection_tools import enhanced_tools_to_agent_tools
                except ImportError:
                    from enhanced_detection_tools import enhanced_tools_to_agent_tools
                tools = enhanced_tools_to_agent_tools(enhanced_tools)
                print(f"|  [ENHANCED] 使用增强工具集（{len(tools)}个工具，基于ScanCode）")

                # [P1] 构建Agent规则，排除已覆盖的证据
                agent_infringement_pairs = []
                for pair in infringement_pairs:
                    filtered_evidences = [
                        ev for ev in pair["infringement"].get("evidences", [])
                        if ev["evidenceid"] not in covered_evidence_ids
                    ]

                    if filtered_evidences:  # 只包含还需要收集证据的侵权行为
                        agent_pair = pair.copy()
                        agent_pair["infringement"] = pair["infringement"].copy()
                        agent_pair["infringement"]["evidences"] = filtered_evidences
                        agent_infringement_pairs.append(agent_pair)

                # 如果所有证据都被覆盖了，直接返回预收集的证据
                if not agent_infringement_pairs:
                    print(f"|  [AGENT] 所有证据已被ScanCode覆盖，无需Agent收集")
                    return collected_evidences

                # [P4] 构建项目画像（基于ScanCode结果）
                project_profile = self._build_project_profile(scancode_results)
                print(f"|  [PROFILE] 项目画像: {project_profile['language']}项目, {project_profile['total_files']}个文件")

                # [P3] 构建全局证据池摘要（含 Step 3 预注入结论）
                global_evidence_summary = ""
                if self.global_evidence_pool["evidence_summary"]:
                    print(f"|  [POOL] 注入全局证据池（{len(self.global_evidence_pool['evidence_summary'])}条已收集证据）")

                    # 按工具分组显示
                    tool_groups = {}
                    for ev in self.global_evidence_pool["evidence_summary"]:
                        tool = ev["tool"]
                        if tool not in tool_groups:
                            tool_groups[tool] = []
                        tool_groups[tool].append(ev)

                    summary_lines = ["以下是系统已在之前的场景中收集到的证据，严禁重复调用相关工具：\n"]
                    for tool, evidences in tool_groups.items():
                        summary_lines.append(f"\n【已调用工具】{tool}（已调用{self.global_evidence_pool['tool_call_count'].get(tool, 0)}次）")
                        for ev in evidences[:3]:  # 每个工具最多显示3条
                            summary_lines.append(f"  - {ev['name']}: {ev['value']}")
                        if len(evidences) > 3:
                            summary_lines.append(f"  ... 还有{len(evidences)-3}条")

                    global_evidence_summary = "\n".join(summary_lines)
                    print(f"|  [POOL] 摘要已生成（{len(global_evidence_summary)}字符）")

                rules_for_agent = {
                    "scenario": scenario.value,
                    "infringement_pairs": agent_infringement_pairs,
                    "pre_collected_evidences": [
                        {"id": e["id"], "name": e["name"], "value": e["value"]}
                        for e in collected_evidences
                    ],
                    "global_evidence_summary": global_evidence_summary,  # [P3] 注入全局证据池
                    "project_profile": project_profile  # [P4] 注入项目画像
                }

                agent = ReActAgent(
                    project_dir=str(self.project_dir),
                    rules=rules_for_agent,
                    available_tools=tools,
                    model=self.model,
                    api_base=self.api_base,
                    api_key=self.api_key,
                    max_iterations=30,  # [P2] 提高迭代次数
                    project_profile=project_profile  # [P4] 传递项目画像
                )

                print(f"|  [AGENT] 开始Agent证据收集（已预收集{len(collected_evidences)}个证据）")
                agent_result = agent.run()

                # [FIX] 解析 Agent 返回值（新格式：dict 含 evidences + infringement_assessments）
                if isinstance(agent_result, dict):
                    agent_evidences = agent_result.get("evidences", [])
                    agent_assessments = agent_result.get("infringement_assessments", [])
                elif isinstance(agent_result, list):
                    # 兼容旧格式（纯 evidences 列表）
                    agent_evidences = agent_result
                    agent_assessments = []
                else:
                    agent_evidences = []
                    agent_assessments = []

                # [FIX] 提取 gate 检查失败的侵权行为 ID
                gate_failed_ids = set()
                for assessment in agent_assessments:
                    if not assessment.get("gate_passed", True):
                        gate_failed_ids.add(assessment.get("infringement_id", ""))

                if gate_failed_ids:
                    print(f"  [GATE] gate 检查未通过的侵权行为: {gate_failed_ids}")

                if not agent_evidences:
                    print("  [!]  Agent未返回证据")
                else:
                    print(f"  [OK] Agent收集到 {len(agent_evidences)} 个证据")
                    collected_evidences.extend(agent_evidences)

                    # [P3] 更新全局证据池（从Agent的工具调用历史中提取）
                    if hasattr(agent, 'tool_call_history') and agent.tool_call_history:
                        for tool_name, (call_count, tool_result) in agent.tool_call_history.items():
                            # 更新工具调用计数
                            self.global_evidence_pool["tool_call_count"][tool_name] = \
                                self.global_evidence_pool["tool_call_count"].get(tool_name, 0) + call_count

                            # 保存工具结果（始终以 list 存储，避免类型不一致）
                            if tool_name not in self.global_evidence_pool["tool_results"]:
                                self.global_evidence_pool["tool_results"][tool_name] = [tool_result] if tool_result else []
                            elif isinstance(self.global_evidence_pool["tool_results"][tool_name], list):
                                self.global_evidence_pool["tool_results"][tool_name].append(tool_result)

                            # 提取证据信息并添加到摘要（支持tool_used和tool两种字段名）
                            for ev in agent_evidences:
                                ev_tool = ev.get("tool_used") or ev.get("tool")  # 兼容两种字段名
                                if ev_tool == tool_name:
                                    self.global_evidence_pool["evidence_summary"].append({
                                        "tool": tool_name,
                                        "id": ev.get("evidence_id") or ev.get("id", ""),
                                        "name": ev.get("name", ""),
                                        "value": str(ev.get("value", ""))[:100]  # 限制长度
                                    })

                        print(f"|  [POOL] 全局证据池已更新（{len(self.global_evidence_pool['evidence_summary'])}条证据）")

            except Exception as e:
                print(f"  [!]  Agent执行失败: {e}")
                print(f"  降级到简化模式...")

        # 简化模式或Agent失败后的补充
        additional_evidences = self._collect_evidences_simple(
            infringement_pairs,
            covered_evidence_ids
        )
        collected_evidences.extend(additional_evidences)

        return {
            "evidences": collected_evidences,
            "gate_failed_ids": gate_failed_ids if 'gate_failed_ids' in dir() else set()
        }

    def _build_project_profile(self, scancode_results: dict) -> dict:
        """
        构建项目画像（基于ScanCode结果）

        返回项目画像字典，包含：
        - language: 主要编程语言
        - total_files: 总文件数
        - dependencies: 依赖包数量
        - has_binaries: 是否有二进制文件
        - file_types: 文件类型分布
        """
        if not scancode_results or not scancode_results.get("success"):
            return {
                "language": "Unknown",
                "total_files": 0,
                "dependencies": 0,
                "has_binaries": False,
                "file_types": {},
                "recommendations": []
            }

        stats = scancode_results.get("statistics", {})

        # 统计文件类型
        file_exts = {}
        files_data = scancode_results.get("files", [])
        for file_info in files_data[:100]:  # 只统计前100个文件
            path = file_info.get("path", "")
            ext = Path(path).suffix.lower()
            if ext:
                file_exts[ext] = file_exts.get(ext, 0) + 1

        # 确定主要语言
        total_files = stats.get("total_files", 0)
        dependencies = stats.get("total_dependencies", 0)

        # [改进] 语言检测：找出最常见的文件类型
        language = "Unknown"
        if file_exts:
            # 按数量排序，找出最多的文件类型
            sorted_exts = sorted(file_exts.items(), key=lambda x: x[1], reverse=True)
            top_ext, top_count = sorted_exts[0]

            # 语言检测优先级（改进：降低阈值，增加灵活性）
            if ".py" in file_exts and file_exts[".py"] >= min(20, total_files * 0.1):
                # 有至少20个.py文件，或者.py文件占10%以上
                language = "Python"
            elif ".js" in file_exts and file_exts[".js"] >= min(20, total_files * 0.1):
                language = "JavaScript"
            elif ".java" in file_exts:
                language = "Java"
            elif ".go" in file_exts:
                language = "Go"
            elif ".c" in file_exts or ".h" in file_exts or ".cpp" in file_exts:
                language = "C/C++"
            elif top_count >= total_files * 0.05:  # 最多的文件类型占5%以上
                # 使用最常见的文件扩展名作为语言
                ext_to_lang = {
                    ".py": "Python",
                    ".js": "JavaScript",
                    ".ts": "TypeScript",
                    ".java": "Java",
                    ".go": "Go",
                    ".rs": "Rust",
                    ".c": "C",
                    ".cpp": "C++",
                    ".cc": "C++",
                    ".h": "C/C++",
                    ".hpp": "C++",
                }
                language = ext_to_lang.get(top_ext, top_ext.replace(".", "").upper())

        # 检测二进制文件
        has_binaries = any(ext in file_exts for ext in [".exe", ".dll", ".so", ".dylib", ".bin"])

        # 生成建议
        recommendations = []
        if language == "Python":
            recommendations.append("优先检查：requirements.txt, setup.py中的依赖声明")
            recommendations.append("跳过：check_object_files（Python项目无对象文件）")
            recommendations.append("跳过：check_linking_type（Python是解释型语言）")
        elif language == "JavaScript":
            recommendations.append("优先检查：package.json中的依赖声明")
            recommendations.append("跳过：check_object_files（JavaScript项目无对象文件）")
        elif language == "Java":
            recommendations.append("优先检查：pom.xml, build.gradle中的依赖声明")
        elif language == "C/C++":
            recommendations.append("检查：Makefile, CMakeLists.txt")
            recommendations.append("检查：静态链接（.a文件）和动态链接（.so文件）")

        return {
            "language": language,
            "total_files": total_files,
            "dependencies": dependencies,
            "has_binaries": has_binaries,
            "file_types": dict(sorted(file_exts.items(), key=lambda x: x[1], reverse=True)[:10]),
            "recommendations": recommendations
        }

    def _pre_collect_evidences_from_scancode(
        self,
        scancode_results: dict,
        infringement_pairs: list
    ) -> tuple[List[dict], set]:
        """
        从ScanCode结果中预收集证据

        返回:
        - pre_collected: 预收集的证据列表
        - covered_evidence_ids: 已覆盖的证据ID集合
        """
        pre_collected = []
        covered_evidence_ids = set()

        # 获取ScanCode统计信息
        license_type = scancode_results.get("license")
        stats = scancode_results.get("statistics", {})
        dependencies = stats.get("total_dependencies", 0)
        files_without_copyrights = scancode_results.get("files_without_copyrights", 0)
        total_files = stats.get("total_files", 0)

        # 检查每个侵权行为需要的证据
        for pair in infringement_pairs:
            infringement = pair["infringement"]
            infringement_id = infringement["infringementid"]

            for evidence_req in infringement.get("evidences", []):
                evidence_id = evidence_req["evidenceid"]
                tool_name = evidence_req.get("tool", "")

                # GPLEVIDENCE_01: Project License Declaration Mismatch
                if evidence_id == "GPLEVIDENCE_01":
                    is_mismatch = license_type != "GPL-3.0"
                    pre_collected.append({
                        "id": evidence_id,
                        "name": "项目许可证声明不匹配",
                        "value": str(is_mismatch).lower(),
                        "confidence": 0.95 if is_mismatch else 0.0,
                        "tool_used": "scancode_license",
                        "source": "scancode"
                    })
                    covered_evidence_ids.add(evidence_id)

                # GPLEVIDENCE_01B: Used GPL Dependency Libraries
                elif evidence_id == "GPLEVIDENCE_01B":
                    has_gpl_deps = stats.get("copyleft_count", 0) > 0
                    pre_collected.append({
                        "id": evidence_id,
                        "name": "使用了GPL依赖库",
                        "value": str(has_gpl_deps).lower(),
                        "confidence": 0.85 if has_gpl_deps else 0.0,
                        "tool_used": "scancode_dependencies",
                        "source": "scancode"
                    })
                    covered_evidence_ids.add(evidence_id)

                # GPLEVIDENCE_03: Missing Source File Header Declaration
                elif evidence_id == "GPLEVIDENCE_03":
                    missing_ratio = files_without_copyrights / total_files if total_files > 0 else 0
                    pre_collected.append({
                        "id": evidence_id,
                        "name": "源文件缺失版权声明",
                        "value": json.dumps({
                            "total_files": total_files,
                            "files_with_copyrights": total_files - files_without_copyrights,
                            "files_without_copyrights": files_without_copyrights,
                            "missing_ratio": missing_ratio
                        }),
                        "confidence": min(0.9, missing_ratio + 0.1),
                        "tool_used": "scancode_copyrights",
                        "source": "scancode"
                    })
                    covered_evidence_ids.add(evidence_id)

        return pre_collected, covered_evidence_ids

    def _collect_evidences_simple(
        self,
        infringement_pairs: list,
        covered_evidence_ids: set = None
    ) -> List[dict]:
        """
        简化模式：批量调用工具收集证据

        参数:
            infringement_pairs: 侵权行为对列表
            covered_evidence_ids: 已被ScanCode覆盖的证据ID集合

        [STAR] 增强：优先使用 ScanCode 增强工具，回退到原有工具
        [P1] 优化：跳过已被ScanCode覆盖的证据
        """
        if covered_evidence_ids is None:
            covered_evidence_ids = set()

        evidences = []

        # 如果 ScanCode 可用且启用增强工具
        if self.use_enhanced_tools and self.scancode_wrapper.is_available():
            print("  Using enhanced tools (ScanCode-based)...")

            # 创建增强工具
            tools = create_enhanced_tools(
                self.scancode_wrapper,
                str(self.project_dir),
                self.sourcerercc_wrapper
            )

            # 调用增强工具
            for pair in infringement_pairs:
                for req_evid in pair["infringement"].get("evidences", []):
                    evidence_id = req_evid["evidenceid"]
                    tool_name = req_evid["tool"]

                    # [P1] 跳过已被ScanCode覆盖的证据
                    if evidence_id in covered_evidence_ids:
                        print(f"    [SKIP] {evidence_id}: 已被ScanCode覆盖")
                        continue

                    if tool_name in tools:
                        try:
                            result = tools[tool_name].check()

                            if result.success:
                                evidences.append({
                                    "evidence_id": evidence_id,
                                    "name": req_evid["name"],
                                    "value": json.dumps(result.data, ensure_ascii=False)[:500],
                                    "tool_used": tool_name,
                                    "confidence": result.data.get("confidence", req_evid.get("confidence", 0.8)),
                                    "source": result.source
                                })
                                print(f"    [OK] {tool_name}: {result.message}")
                            else:
                                print(f"    [SKIP] {tool_name}: {result.message}")

                        except Exception as e:
                            print(f"  [ERROR] Enhanced tool {tool_name} failed: {e}")

            # 如果增强工具收集到了证据，直接返回
            if evidences:
                return evidences

            print("  No evidences from enhanced tools, falling back to legacy tools...")

        # 增强工具未收集到证据，无更多可用工具
        print("  [INFO] 增强工具未收集到足够证据，返回已有结果")
        return evidences

    # _register_tools 方法已删除，现在使用增强工具
    # 请参考 enhanced_detection_tools.py 中的 create_enhanced_tools() 和 enhanced_tools_to_agent_tools()

    def _identify_scenarios_with_agent(
        self,
        license_type: LicenseType,
        existing_scenarios: List[tuple]
    ) -> List[tuple]:
        """
        使用Agent识别更多代码复用场景

        [STAR] 修复：改用增强工具，避免依赖已弃用的 LicenseDetectionTools

        参数:
            license_type: 许可证类型
            existing_scenarios: ScanCode已识别的场景

        返回:
            Agent识别的新场景列表 [(scenario, explanation), ...]
        """
        agent_scenarios = []

        try:
            print(f"|  [AGENT] 调用工具检测更多场景...")

            # [STAR] 使用增强工具
            enhanced_tools = create_enhanced_tools(
                self.scancode_wrapper if self.scancode_wrapper.is_available() else None,
                str(self.project_dir),
                self.sourcerercc_wrapper
            )

            # 1. 检测静态链接
            try:
                if 'check_binary_files' in enhanced_tools:
                    result = enhanced_tools['check_binary_files'].check()
                    result_str = result.message if result.success else ""
                    if '.a' in result_str or '.lib' in result_str or 'static' in result_str.lower():
                        if ReuseScenario.STATIC_LINKING not in [s[0] for s in existing_scenarios]:
                            agent_scenarios.append((
                                ReuseScenario.STATIC_LINKING,
                                "检测到静态链接迹象（.a/.lib文件）"
                            ))
                            print(f"|    [FOUND] 静态链接")
            except:
                pass

            # 2. 检测动态链接
            try:
                if 'check_binary_files' in enhanced_tools:
                    result = enhanced_tools['check_binary_files'].check()
                    result_str = result.message if result.success else ""
                    if '.so' in result_str or '.dll' in result_str or '.dylib' in result_str:
                        if ReuseScenario.DYNAMIC_LINKING not in [s[0] for s in existing_scenarios]:
                            agent_scenarios.append((
                                ReuseScenario.DYNAMIC_LINKING,
                                "检测到动态链接迹象（.so/.dll文件）"
                            ))
                            print(f"|    [FOUND] 动态链接")
            except:
                pass

            # 3. 检测二进制文件
            # [P0-2] 修复: 只有明确发现二进制文件时才添加场景
            try:
                if 'check_binary_files' in enhanced_tools:
                    result = enhanced_tools['check_binary_files'].check()
                    result_str = result.message if result.success else ""
                    # 修复: 检查中文关键词，只有明确找到二进制文件时才添加场景
                    if ('找到' in result_str or 'WARNING' in result_str) and '个二进制文件' in result_str:
                        if ReuseScenario.BINARY_AGGREGATE not in [s[0] for s in existing_scenarios]:
                            # 只有没有被静态/动态链接覆盖时才添加
                            if ReuseScenario.STATIC_LINKING not in [s[0] for s in agent_scenarios] and \
                               ReuseScenario.DYNAMIC_LINKING not in [s[0] for s in agent_scenarios]:
                                agent_scenarios.append((
                                    ReuseScenario.BINARY_AGGREGATE,
                                    "发现二进制文件分发"
                                ))
                                print(f"|    [FOUND] 二进制分发")
                    elif '未发现' in result_str or 'not found' in result_str.lower():
                        # [DEBUG] 记录为什么没有添加二进制场景
                        print(f"|    [SKIP] 未检测到二进制文件，跳过二进制分发场景")
            except:
                pass

            # 4. 检测Git历史（用于判断库修改）
            try:
                if 'check_git_info' in enhanced_tools:
                    result = enhanced_tools['check_git_info'].check()
                    result_str = result.message if result.success else ""
                    if result_str and ('commit' in result_str.lower() or 'modified' in result_str.lower()):
                        if ReuseScenario.LIBRARY_MODIFICATION not in [s[0] for s in existing_scenarios]:
                            agent_scenarios.append((
                                ReuseScenario.LIBRARY_MODIFICATION,
                                "检测到代码修改痕迹（Git历史）"
                            ))
                            print(f"|    [FOUND] 库修改")
            except:
                pass

            # 5. 代码克隆检测（补充场景）
            try:
                if 'check_code_clones' in enhanced_tools:
                    result = enhanced_tools['check_code_clones'].check()
                    if result.success and result.data.get("has_clones"):
                        clone_summary = result.data.get("summary", {})
                        copyleft = clone_summary.get("copyleft_clone_count", 0)
                        total = result.data.get("total_clone_pairs", 0)
                        if ReuseScenario.SOURCE_CODE_FRAGMENT not in [s[0] for s in existing_scenarios] + agent_scenarios:
                            agent_scenarios.append((
                                ReuseScenario.SOURCE_CODE_FRAGMENT,
                                f"克隆检测发现 {total} 个代码克隆（copyleft: {copyleft}）"
                            ))
                            print(f"|    [FOUND] 源代码片段复用（克隆检测）")
            except:
                pass

        except Exception as e:
            print(f"|  [WARNING] Agent场景识别失败: {e}")

        return agent_scenarios

    def _verify_scenario(self, verification: dict) -> bool:
        """
        执行 scenario_verification 验证该场景是否真正成立

        参数:
            verification: scenario_verification 对象，包含 checks 和 combination_rule

        返回:
            True = 场景验证通过（场景成立）
            False = 场景验证未通过（场景不成立，应跳过）
        """
        checks = verification.get("checks", [])
        combination_rule = verification.get("combination_rule", "OR")

        if not checks:
            return True  # 没有验证条件，默认通过

        # 创建增强工具集
        try:
            enhanced_tools = create_enhanced_tools(
                self.scancode_wrapper if self.scancode_wrapper and self.scancode_wrapper.is_available() else None,
                str(self.project_dir),
                self.sourcerercc_wrapper
            )
        except Exception as e:
            print(f"|   [WARNING] 创建工具集失败: {e}，场景验证默认通过")
            return True

        # 逐个执行 check
        check_results = []
        for check in checks:
            tool_name = check.get("tool_to_use", "")
            check_name = check.get("name", "")
            expected = check.get("expected_result", "")
            weight = check.get("weight", 1.0)

            # 查找对应工具
            tool_instance = enhanced_tools.get(tool_name)
            if not tool_instance:
                print(f"|   [SKIP] 工具 {tool_name} 不存在，跳过检查: {check_name}")
                check_results.append((False, weight))
                continue

            try:
                result = tool_instance.check()
                result_text = result.message if hasattr(result, 'message') else str(result)
                result_data = result.data if hasattr(result, 'data') else {}
                result_str = (result_text + " " + str(result_data)).lower()

                # 判断结果是否匹配 expected_result
                passed = self._check_expected_result(expected, result_str, result_data)
                check_results.append((passed, weight))

                status = "通过" if passed else "未通过"
                print(f"|   [{status}] {check_name} (工具: {tool_name})")

            except Exception as e:
                print(f"|   [ERROR] 检查 {check_name} 执行失败: {e}")
                check_results.append((False, weight))

        if not check_results:
            return True

        # 根据 combination_rule 组合结果
        if combination_rule == "AND":
            return all(passed for passed, _ in check_results)
        elif combination_rule == "OR":
            return any(passed for passed, _ in check_results)
        else:
            # WEIGHTED_SUM / 默认：加权分数 > 0.5 则通过
            total_weight = sum(w for _, w in check_results)
            if total_weight == 0:
                return False
            weighted_score = sum(w for (passed, w) in check_results if passed) / total_weight
            return weighted_score > 0.5

    def _check_expected_result(self, expected: str, result_str: str, result_data: dict) -> bool:
        """
        判断工具返回结果是否匹配 expected_result

        参数:
            expected: 期望结果标识
            result_str: 工具返回的文本（小写）
            result_data: 工具返回的结构化数据
        """
        expected_lower = expected.lower()

        # 基于关键词的匹配策略
        keyword_map = {
            "found_binary_files": ["找到", "二进制", "binary", ".exe", ".dll", ".so", ".app"],
            "has_dependencies": ["依赖", "dependencies", "total_dependencies"],
            "has_gpl_dependency": ["gpl", "copyleft", "is_copyleft"],
            "has_external_copyrights": ["外部版权", "external_copyright", "copyright"],
            "high_missing_copyright_ratio": ["缺少版权", "missing_ratio", "without_copyright"],
            "static_link_detected": ["静态链接", "static", ".a", ".lib"],
            "dynamic_linking": ["动态链接", "dynamic", ".dll", ".so", ".dylib"],
            "derivative_work_indicators": ["修改", "modified", "derivative", "衍生"],
        }

        # 精确匹配 expected_result 关键词
        if expected_lower in keyword_map:
            keywords = keyword_map[expected_lower]
            return any(kw in result_str for kw in keywords)

        # 通用策略：如果 expected_result 中的关键片段出现在结果中
        # 对 expected_result 做 snake_case 拆分，检查关键词
        parts = expected_lower.replace("_", " ").split()
        matched_parts = sum(1 for p in parts if len(p) > 2 and p in result_str)
        if len(parts) > 0 and matched_parts >= max(1, len(parts) // 2):
            return True

        # 结构化数据检查
        if result_data:
            data_str = str(result_data).lower()
            if any(kw in data_str for kw in parts if len(kw) > 2):
                return True

        # 检查是否为否定性结果（工具明确表示没有检测到）
        negative_indicators = ["未检测到", "未发现", "not found", "未找到", "不存在"]
        if any(neg in result_str for neg in negative_indicators):
            return False

        return False

    def _map_scenario_to_id(self, license_type: LicenseType, scenario: ReuseScenario) -> str:
        """将ReuseScenario映射到6.json中的scenarioid"""
        scenario_numbers = {
            ReuseScenario.DEPENDENCY_LIBRARY: "01",
            ReuseScenario.SOURCE_CODE_FRAGMENT: "02",
            ReuseScenario.BINARY_AGGREGATE: "03",
            ReuseScenario.STATIC_LINKING: "04",
            ReuseScenario.DYNAMIC_LINKING: "01",
            ReuseScenario.LIBRARY_MODIFICATION: "03",
        }

        number = scenario_numbers.get(scenario, "01")

        if license_type == LicenseType.GPL_3_0:
            return f"GPLSCENARIO_{number}"
        elif license_type == LicenseType.LGPL:
            return f"LGPLSCENARIO_{number}"
        elif license_type == LicenseType.APACHE_2_0:
            return f"APACHESCENARIO_{number}"
        elif license_type == LicenseType.MIT:
            return f"MITSCENARIO_{number}"
        else:
            return f"GPLSCENARIO_{number}"

    def _universal_detection(self) -> dict:
        """许可证未知时的通用检测"""
        return {
            "license_type": "Unknown",
            "scenarios_detected": [],
            "detection_summary": {
                "total_infringements": 0,
                "confirmed": 0,
                "likely": 0,
                "has_infringement": False
            },
            "infringement_details": [],
            "recommendations": [
                "请为项目添加明确的LICENSE文件",
                "重新运行检测以进行深度分析"
            ]
        }

    # ======================
    # 输出格式化方法
    # ======================

    def _print_header(self):
        """打印系统头部"""
        print("\n" + "="*70)
        print(" Open Source License Infringement Detection System")
        print(" Correct Workflow v2.0 - ScanCode-based")
        print("="*70)

    def _print_step_header(self, step_num: int, title: str):
        """打印步骤头部"""
        print(f"\nStep {step_num}: {title}")
        print("-"*70)

    def _print_final_summary(self, report: dict):
        """打印最终摘要"""
        print("\n" + "="*70)
        print(" 检测摘要")
        print("="*70)

        summary = report.get("detection_summary", {})

        print(f"\n基本信息:")
        print(f"  许可证类型: {report.get('license_type', 'Unknown')}")
        print(f"  检测到的场景: {len(report.get('scenarios_detected', []))}")
        print(f"  项目名称: {self.project_dir.name}")

        print(f"\n侵权检测结果:")
        confirmed = summary.get('confirmed', 0)
        likely = summary.get('likely', 0)
        total = summary.get('total_infringements', 0)

        print(f"  确认侵权: {confirmed}")
        print(f"  可能侵权: {likely}")
        print(f"  总计检查: {total}")

        if summary.get("has_infringement"):
            print(f"\n  结论: 发现潜在许可证侵权风险！")
        else:
            print(f"\n  结论: 未发现明显的许可证侵权")

        print(f"\n建议:")
        recommendations = report.get('recommendations', [])
        for i, rec in enumerate(recommendations[:3], 1):
            print(f"  {i}. {rec}")

        print("\n" + "="*70 + "\n")


# ======================
# 命令行接口
# ======================

import click

@click.command()
@click.argument('project_directory', type=click.Path(exists=True, file_okay=False, dir_okay=True))
@click.option('--rule-file', default=None, help='许可证规则文件路径（默认：core/rules_enhanced.json）')
@click.option('--model', default=None, help='模型名称 (默认: 从环境变量LLM_MODEL读取)')
@click.option('--api-base', help='API基础URL')
@click.option('--api-key', help='API密钥')
@click.option('--output', '-o', type=click.Path(), help='输出JSON报告到文件')
@click.option('--simple', is_flag=True, help='使用简化模式（不使用Agent，批量调用工具）')
@click.option('--force-rescan', is_flag=True, help='强制重新扫描（默认使用缓存的扫描结果）')
def main(project_directory: str,
         rule_file: str,
         model: str,
         api_base: str,
         api_key: str,
         output: str,
         simple: bool,
         force_rescan: bool):
    """
    正确的许可证侵权检测流程

    正确流程：
      1. 许可证检测
      2. 代码克隆检测（前置）
      3. 场景识别（基于克隆）
      4. 多场景并行处理
      5. 汇总判定

    ScanCode 缓存机制：
      - 首次运行会执行 ScanCode 扫描（较慢）
      - 后续运行会自动使用缓存的扫描结果（较快）
      - 使用 --force-rescan 可强制重新扫描

    示例:
        # 完整模式（使用Agent）
        python correct_workflow.py /path/to/project

        # 简化模式（快速检测）
        python correct_workflow.py /path/to/project --simple

        # 保存报告
        python correct_workflow.py /path/to/project --output report.json

        # 强制重新扫描（忽略缓存）
        python correct_workflow.py /path/to/project --force-rescan
    """

    print("\n" + "="*70)
    print("     许可证侵权检测系统（正确流程版本）")
    print("     License Infringement Detection System")
    print("     正确流程：克隆检测 -> 场景识别 -> 多场景处理")
    print("="*70)

    # 创建工作流
    workflow = CorrectLicenseDetectionWorkflow(
        project_dir=project_directory,
        rule_file=rule_file,
        model=model,
        api_base=api_base,
        api_key=api_key
    )

    # 运行检测
    report = workflow.run(use_agent=not simple, force_rescan=force_rescan)

    # 保存报告
    if output:
        from license_detection_agent import ReportGenerator
        report_generator = ReportGenerator()
        report_generator.save_report(report, output)
        print(f"\n[OK] 报告已保存到: {Path(output).absolute()}")

    # 返回退出码
    exit_code = 1 if report["detection_summary"]["has_infringement"] else 0
    print(f"\n状态: {'[!]  发现潜在侵权' if report['detection_summary']['has_infringement'] else '[OK] 未发现侵权'}")
    print("="*70 + "\n")

    return exit_code


if __name__ == "__main__":
    main()
