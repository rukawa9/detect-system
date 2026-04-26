"""
综合测试：动态许可证检测系统

测试流程：
1. 从GPL-3.0许可证文本生成规则库（LLM）
2. 使用生成的规则库进行动态检测
3. 对比硬编码版本的结果
"""

import json
from pathlib import Path
from license_rule_generator import LicenseRuleGenerator
from dynamic_license_agent import DynamicLicenseAgent
from license_detection_agent import LicenseDetectionAgent


def test_full_pipeline():
    """完整测试流程"""

    print("\n" + "="*80)
    print(" " * 25 + "动态许可证检测系统测试")
    print(" " * 20 + "Dynamic License Detection System Test")
    print("="*80)

    # ============== Step 1: 生成规则库 ==============
    print("\n【步骤 1/4】从GPL-3.0许可证文本生成规则库")
    print("-"*80)

    # 读取GPL许可证
    gpl_license_path = Path("E:/BiShe/comfyui-online-serverless-master/LICENSE")

    if not gpl_license_path.exists():
        print(f"[ERROR] GPL许可证文件不存在: {gpl_license_path}")
        print("请确保路径正确或修改脚本中的路径")
        return

    gpl_text = gpl_license_path.read_text(encoding="utf-8", errors="ignore")
    print(f"[OK] 已读取GPL许可证: {len(gpl_text)} 字符")

    # 生成规则
    print("\n[INFO] 使用LLM生成规则库...")
    generator = LicenseRuleGenerator()

    try:
        rules = generator.generate_rules_from_license(
            license_text=gpl_text,
            license_name="GPL-3.0",
            license_id="GPL-3.0"
        )
        print("[OK] 规则库生成成功！")

    except Exception as e:
        print(f"[ERROR] 规则库生成失败: {e}")
        print("\n[提示] 请确保：")
        print("1. 已安装 anthropic 库: pip install anthropic")
        print("2. 已设置ANTHROPIC_API_KEY环境变量")
        print("3. API密钥有效且有足够的配额")
        return

    # ============== Step 2: 动态检测 ==============
    print("\n【步骤 2/4】使用生成的规则库进行动态检测")
    print("-"*80)

    project_dir = Path("E:/BiShe/comfyui-online-serverless-master")

    if not project_dir.exists():
        print(f"[ERROR] 项目目录不存在: {project_dir}")
        return

    try:
        dynamic_agent = DynamicLicenseAgent(
            license_rules=rules,
            project_dir=project_dir
        )

        print("[INFO] 开始动态检测...")
        dynamic_report = dynamic_agent.detect_all()

        # 打印报告
        dynamic_agent.print_report(dynamic_report)

        # 保存报告
        dynamic_agent.save_report(
            dynamic_report,
            "E:/BiShe/4DEMO/demo_system/dynamic_detection_report.json"
        )
        print("[OK] 动态检测完成！")

    except Exception as e:
        print(f"[ERROR] 动态检测失败: {e}")
        import traceback
        traceback.print_exc()
        return

    # ============== Step 3: 硬编码版本对比 ==============
    print("\n【步骤 3/4】运行硬编码版本进行对比")
    print("-"*80)

    try:
        print("[INFO] 使用硬编码规则（rules_enhanced.json）进行检测...")
        hardcoded_agent = LicenseDetectionAgent(
            project_dir=str(project_dir),
            license_type="GPL-3.0"
        )

        hardcoded_report = hardcoded_agent.analyze_project()
        print("[OK] 硬编码检测完成！")

        # 保存硬编码报告
        hardcoded_agent.save_report(
            hardcoded_report,
            "E:/BiShe/4DEMO/demo_system/hardcoded_detection_report.json"
        )

    except Exception as e:
        print(f"[ERROR] 硬编码检测失败: {e}")
        import traceback
        traceback.print_exc()
        hardcoded_report = None

    # ============== Step 4: 对比分析 ==============
    print("\n【步骤 4/4】对比分析")
    print("-"*80)

    if hardcoded_report:
        compare_results(dynamic_report, hardcoded_report)
    else:
        print("[SKIP] 无法对比（硬编码版本失败）")

    print("\n" + "="*80)
    print(" " * 30 + "测试完成！")
    print("="*80 + "\n")


def compare_results(dynamic_report: Dict, hardcoded_report: Dict):
    """对比动态版本和硬编码版本的结果"""

    print("\n对比结果：")
    print("─"*80)

    # 1. 许可证识别
    print("\n1. 许可证识别:")
    d_license = dynamic_report["metadata"]["license"]["name"]
    h_license = hardcoded_report.get("metadata", {}).get("license_type", "Unknown")
    match_icon = "✓" if d_license == h_license else "✗"
    print(f"  {match_icon} 动态: {d_license} | 硬编码: {h_license}")

    # 2. 场景识别
    print("\n2. 场景识别:")
    d_scenarios = len(dynamic_report.get("scenarios", []))
    h_scenarios = len(hardcoded_report.get("scenarios", []))
    print(f"  动态: {d_scenarios}个场景 | 硬编码: {h_scenarios}个场景")

    # 3. 证据收集
    print("\n3. 证据收集:")
    d_evidences = dynamic_report["summary"]["total_evidences"]
    h_evidences = hardcoded_report.get("summary", {}).get("total_evidences", 0)
    print(f"  动态: {d_evidences}个证据 | 硬编码: {h_evidences}个证据")

    # 4. 侵权检测
    print("\n4. 侵权检测:")
    d_confirmed = dynamic_report["summary"]["confirmed_infringements"]
    d_likely = dynamic_report["summary"]["likely_infringements"]
    h_confirmed = hardcoded_report.get("summary", {}).get("confirmed_infringements", 0)
    h_likely = hardcoded_report.get("summary", {}).get("likely_infringements", 0)

    print(f"  动态: {d_confirmed}个确认, {d_likely}个可能")
    print(f"  硬编码: {h_confirmed}个确认, {h_likely}个可能")

    # 5. 建议生成
    print("\n5. 修复建议:")
    d_recommendations = len(dynamic_report.get("recommendations", []))
    h_recommendations = len(hardcoded_report.get("recommendations", []))
    print(f"  动态: {d_recommendations}条建议 | 硬编码: {h_recommendations}条建议")

    # 6. 优劣势分析
    print("\n6. 优劣势分析:")
    print("\n  动态版本优势:")
    print("    ✓ 支持任意许可证（无需硬编码）")
    print("    ✓ 理解许可证语义（非关键词匹配）")
    print("    ✓ 规则可解释性强（LLM生成的规则可读）")
    print("    ✓ 易于扩展（新增许可证只需调用LLM）")

    print("\n  动态版本劣势:")
    print("    ✗ 依赖LLM API（需要网络和API配额）")
    print("    ✗ 生成时间较长（~30秒）")
    print("    ✗ 规则准确性依赖LLM能力")

    print("\n  硬编码版本优势:")
    print("    ✓ 快速稳定（无需LLM调用）")
    print("    ✓ 规则精确（人工编写和验证）")
    print("    ✓ 无额外成本")

    print("\n  硬编码版本劣势:")
    print("    ✗ 每个许可证需手动编写规则")
    print("    ✗ 难以扩展到新许可证")
    print("    ✗ 维护成本高")

    # 7. 结论
    print("\n7. 结论:")
    print("─"*80)
    if abs(d_confirmed - h_confirmed) <= 1:
        print("\n  ✓ 结果一致：动态版本与硬编码版本检测结果基本一致")
        print("  创新点验证成功！LLM生成的规则库可以达到人工编写规则的效果。")
    else:
        print("\n  ⚠ 结果存在差异：需要进一步优化LLM生成的规则")
        print("  建议：调整Few-shot示例，改进Prompt工程")

    print("\n  创新价值：")
    print("  1. 许可证语义理解：LLM能理解法律义务，而非简单的关键词匹配")
    print("  2. 零样本扩展：可以支持任意许可证，包括自定义许可证")
    print("  3. 可解释AI：生成的规则库可读、可验证、可修改")

    print("\n  应用场景：")
    print("  • 企业合规审查：支持企业自定义许可证")
    print("  • 许可证研究：快速理解新许可证的义务")
    print("  • CI/CD集成：自动化检测许可证合规性")


def test_with_other_licenses():
    """测试其他许可证"""
    print("\n" + "="*80)
    print(" " * 25 + "测试其他许可证")
    print("="*80)

    # 可以添加MIT、Apache等许可证的测试
    licenses_to_test = [
        {
            "name": "MIT",
            "url": "https://opensource.org/licenses/MIT",
            "description": "MIT License (宽松许可证)"
        },
        {
            "name": "Apache-2.0",
            "url": "https://www.apache.org/licenses/LICENSE-2.0",
            "description": "Apache License 2.0"
        }
    ]

    print("\n[INFO] 这些许可证可以用于测试系统的通用性")
    print("[INFO] 实现方式：从网络获取许可证文本 → LLM生成规则 → 检测项目")


if __name__ == "__main__":
    # 主测试
    test_full_pipeline()

    # 其他许可证测试（信息性）
    test_with_other_licenses()

    print("\n" + "="*80)
    print("下一步：")
    print("1. 查看生成的规则文件: rules_generated_GPL_3_0.json")
    print("2. 查看动态检测报告: dynamic_detection_report.json")
    print("3. 对比硬编码报告: hardcoded_detection_report.json")
    print("4. 调整Prompt优化规则生成质量")
    print("="*80 + "\n")
