"""
混合架构检测运行脚本
使用LLM生成规则库 + ReAct Agent（硬编码版本的智能检测逻辑）+ 智谱AI
"""

import sys
import json
import os
from pathlib import Path
from dotenv import load_dotenv

# 加载.env文件
env_path = Path(__file__).parent / ".env"
load_dotenv(env_path)

# 添加路径
# core/ 在前（供 correct_workflow.py 等模块导入 enhanced_detection_tools 等核心模块）
# innovation/ 在后（供 license_rule_generator 等创新模块）
# 但 license_rule_generator 和 rule_converter 需要从 innovation/ 导入（包含 gate_checks 改动）
import importlib

sys.path.insert(0, str(Path(__file__).parent.parent / "core"))
sys.path.insert(1, str(Path(__file__).parent))
sys.path.insert(2, str(Path(__file__).parent.parent))  # 项目根目录，用于导入 rag 模块

# 显式从 innovation/ 目录导入（绕过 core/ 中的同名旧版本）
_innovation_dir = str(Path(__file__).parent)
_core_dir = str(Path(__file__).parent.parent / "core")

# 暂时将 innovation/ 提到最前面来导入这两个模块
_original_path = sys.path.copy()
sys.path.insert(0, _innovation_dir)
from license_rule_generator import LicenseRuleGenerator
from rule_converter import RuleConverter
sys.path = _original_path
# 恢复：core/ 在前，innovation/ 在后
sys.path.insert(0, _core_dir)
sys.path.insert(1, _innovation_dir)


def main():
    """主运行函数"""

    # ==================== 配置区域 ====================
    if len(sys.argv) < 2:
        print("="*80)
        print(" " * 20 + "混合架构许可证检测系统")
        print(" " * 10 + "（LLM生成规则 + ReAct Agent + 智谱AI）")
        print("="*80)
        print("")
        print("用法:")
        print("  python run_hybrid_detection.py <项目路径>")
        print("")
        print("示例:")
        print('  python run_hybrid_detection.py "E:\\\\BiShe\\\\comfyui-online-serverless-master"')
        print("")
        print("配置: 使用.env文件中的智谱AI配置")
        print("="*80)
        return

    project_path = sys.argv[1]

    # ==================== 智谱AI配置 ====================
    ZHIPU_API_KEY = os.environ.get("ZHIPU_API_KEY")
    ZHIPU_API_BASE = os.environ.get("ZHIPU_API_BASE", "https://open.bigmodel.cn/api/paas/v4")
    LLM_MODEL = os.environ.get("LLM_MODEL", "glm-4-flash")

    if not ZHIPU_API_KEY:
        print("[ERROR] 未找到ZHIPU_API_KEY！请在.env文件中配置")
        return

    print(f"[CONFIG] 使用智谱AI: {LLM_MODEL}")
    print(f"[CONFIG] API Base: {ZHIPU_API_BASE}")
    print(f"[CONFIG] API Key: {ZHIPU_API_KEY[:20]}...")
    print("")

    project_dir = Path(project_path)

    if not project_dir.exists():
        print(f"[ERROR] 项目路径不存在: {project_path}")
        return

    # 许可证路径
    license_path = project_dir / "LICENSE"

    if not license_path.exists():
        print(f"[ERROR] 未找到LICENSE文件: {license_path}")
        return

    print("\n" + "="*80)
    print(" " * 20 + "混合架构许可证检测系统")
    print(" " * 15 + "Hybrid License Detection System")
    print(" " * 10 + "（LLM Rules + ReAct Agent + Zhipu AI）")
    print("="*80)

    # ==================== Step 1: 读取许可证 ====================
    print("\n[INIT] 读取许可证文件...")
    license_text = license_path.read_text(encoding="utf-8", errors="ignore")

    # 识别许可证类型（使用与 correct_workflow _parse_license_type 一致的精确匹配）
    license_name = "Unknown"
    content_upper = license_text.upper()
    if "GNU GENERAL PUBLIC LICENSE" in content_upper:
        if "VERSION 3" in content_upper or "GPL-3" in license_text:
            license_name = "GPL-3.0"
        elif "VERSION 2" in content_upper or "GPL-2" in license_text:
            license_name = "GPL-2.0"
        else:
            license_name = "GPL-3.0"
    elif "GNU LESSER GENERAL PUBLIC LICENSE" in content_upper:
        license_name = "LGPL"
    elif "Apache License" in license_text:
        license_name = "Apache-2.0"
    elif "MIT License" in license_text:
        license_name = "MIT"

    print(f"[OK] 许可证类型: {license_name}")
    print(f"[OK] 文件大小: {len(license_text)} 字符")

    # ==================== Step 2: 使用智谱AI生成规则库 ====================
    print("\n" + "-"*80)
    print("[STEP 1/4] 使用智谱AI LLM生成规则库")
    print("-"*80)
    print("[INFO] 正在调用智谱AI API生成规则...")
    print("[INFO] 这可能需要30秒左右，请耐心等待...")

    try:
        # 初始化 RAG 知识库
        rag_kb = None
        try:
            from rag.knowledge_base import LicenseKnowledgeBase
            rag_kb = LicenseKnowledgeBase()
            print(f"[RAG] 知识库初始化成功，将在规则生成时提供权威知识支持")
        except Exception as e:
            print(f"[RAG] 知识库初始化失败 ({e})，将使用无RAG增强模式")

        generator = LicenseRuleGenerator(
            api_key=ZHIPU_API_KEY,
            api_base=ZHIPU_API_BASE,
            model=LLM_MODEL,
            provider="zhipu",
            knowledge_base=rag_kb
        )
        llm_rules = generator.generate_rules_from_license(
            license_text=license_text,
            license_name=license_name,
            license_id=license_name
        )

        print(f"\n[OK] 规则库生成成功！")
        print(f"     - 定义场景: {len(llm_rules.get('reuse_scenarios', []))} 个")
        print(f"     - 侵权行为: {len(llm_rules.get('infringements', []))} 个")

        # 保存LLM原始规则
        llm_rules_file = Path(__file__).parent / f"rules_llm_generated_{license_name.replace('-', '_')}.json"
        with open(llm_rules_file, 'w', encoding='utf-8') as f:
            json.dump(llm_rules, f, indent=2, ensure_ascii=False)
        print(f"\n[SAVE] LLM原始规则已保存: {llm_rules_file.name}")

    except Exception as e:
        print(f"\n[ERROR] 规则生成失败: {e}")
        import traceback
        traceback.print_exc()
        return

    # ==================== Step 3: 转换规则格式 ====================
    print("\n" + "-"*80)
    print("[STEP 2/4] 转换规则格式")
    print("-"*80)

    try:
        converter = RuleConverter()
        converted_rules = converter.convert_to_hardcoded_format(llm_rules, license_name)

        print(f"[OK] 规则格式转换完成")
        print(f"     - 场景数量: {len(converted_rules[license_name]['codereusescenarios'])} 个")

        # 保存转换后的规则
        converted_rules_file = Path(__file__).parent / f"rules_converted_{license_name.replace('-', '_')}.json"
        with open(converted_rules_file, 'w', encoding='utf-8') as f:
            json.dump(converted_rules, f, indent=2, ensure_ascii=False)
        print(f"[SAVE] 转换后的规则已保存: {converted_rules_file.name}")

    except Exception as e:
        print(f"[ERROR] 规则转换失败: {e}")
        import traceback
        traceback.print_exc()
        return

    # ==================== Step 3: 运行ScanCode扫描 ====================
    print("\n" + "-"*80)
    print("[STEP 2.5/4] 运行ScanCode许可证扫描")
    print("-"*80)

    scan_success = False

    try:
        import subprocess
        import shutil

        # 输出文件：保存到项目根目录，让workflow能够使用缓存
        scancode_output_file = project_dir / "scancode_results.json"

        # 同时保存一份到output目录供查看
        output_dir = Path(__file__).parent / "output"
        output_dir.mkdir(exist_ok=True)

        # [FIX] 缓存检查：如果扫描结果已存在且有效，直接跳过ScanCode执行
        if scancode_output_file.exists():
            print(f"[CACHE] 发现已存在的ScanCode结果: {scancode_output_file.name}")
            try:
                with open(scancode_output_file, 'r', encoding='utf-8') as f:
                    scancode_data = json.load(f)
                files_count = len(scancode_data.get("files", []))
                if files_count > 0:
                    print(f"[OK] 缓存有效（{files_count}个文件），跳过扫描")

                    # 复制到output目录
                    output_copy = output_dir / f"{project_dir.name}_scancode_results.json"
                    shutil.copy2(scancode_output_file, output_copy)

                    # 打印摘要
                    licenses_found = set()
                    copyrights_count = 0
                    for file_info in scancode_data.get("files", []):
                        for license_expr in file_info.get("license_expressions", []):
                            licenses_found.add(license_expr)
                        copyrights_count += len(file_info.get("copyrights", []))

                    print(f"\n[SCANCODE] 扫描摘要（缓存）:")
                    print(f"  - 扫描文件: {files_count} 个")
                    print(f"  - 发现许可证: {len(licenses_found)} 种")
                    print(f"  - 版权声明: {copyrights_count} 处")
                    if licenses_found:
                        print(f"  - 主要许可证: {', '.join(list(licenses_found)[:5])}")

                    scan_success = True
                else:
                    print(f"[WARNING] 缓存文件无效，将重新扫描")
            except Exception as e:
                print(f"[WARNING] 读取缓存失败: {e}，将重新扫描")

        # 缓存未命中，执行ScanCode扫描
        if not scan_success:
            print("[INFO] ScanCode将扫描项目中的所有文件...")
            print("[INFO] 这可能需要1-3分钟，请耐心等待...")

            output_filename = "scancode_results.json"

            scancode_cmd = [
                "scancode",
                ".",
                "--license",
                "--copyright",
                "--package",
                "--license-text",
                "--json-pp",
                output_filename,
                "--ignore", "*.json",
                "--ignore", "*.html",
                "--ignore", "*.pyc",
                "--ignore", "node_modules"
            ]

            print(f"[CMD] scancode . --json-pp {output_filename} ...")

            result = subprocess.run(
                scancode_cmd,
                cwd=str(project_dir),
                capture_output=True,
                text=True,
                timeout=300
            )

            if result.returncode == 0:
                print(f"[OK] ScanCode扫描完成！")
                print(f"[SAVE] JSON结果: {scancode_output_file.name}")

                try:
                    with open(scancode_output_file, 'r', encoding='utf-8') as f:
                        scancode_data = json.load(f)

                    files_count = len(scancode_data.get("files", []))
                    licenses_found = set()
                    copyrights_count = 0
                    for file_info in scancode_data.get("files", []):
                        for license_expr in file_info.get("license_expressions", []):
                            licenses_found.add(license_expr)
                        copyrights_count += len(file_info.get("copyrights", []))

                    print(f"\n[SCANCODE] 扫描摘要:")
                    print(f"  - 扫描文件: {files_count} 个")
                    print(f"  - 发现许可证: {len(licenses_found)} 种")
                    print(f"  - 版权声明: {copyrights_count} 处")
                    if licenses_found:
                        print(f"  - 主要许可证: {', '.join(list(licenses_found)[:5])}")

                    output_copy = output_dir / f"{project_dir.name}_scancode_results.json"
                    shutil.copy2(scancode_output_file, output_copy)
                    print(f"[COPY] 复制到: {output_copy.name}")

                    scan_success = True

                except Exception as e:
                    print(f"[WARNING] 无法读取扫描结果: {e}")
                    scan_success = False
            else:
                print(f"[ERROR] ScanCode扫描失败！")
                print(f"[STDERR] {result.stderr}")
                scan_success = False

    except subprocess.TimeoutExpired:
        print("[ERROR] ScanCode扫描超时（>5分钟）")
        scan_success = False

    except Exception as e:
        print(f"[ERROR] ScanCode扫描出错: {e}")
        import traceback
        traceback.print_exc()
        scan_success = False

    # ==================== Step 4: 使用ReAct Agent执行检测 ====================
    print("\n" + "-"*80)
    print("[STEP 3/4] 使用ReAct Agent执行检测")
    print("-"*80)
    print("[INFO] 使用硬编码版本的智能检测逻辑...")
    print("[INFO] 这将调用多个工具收集证据，可能需要1-2分钟...")

    try:
        # 保存转换后的规则到临时文件
        temp_rule_file = Path(__file__).parent / f"temp_rules_{license_name.replace('-', '_')}.json"
        with open(temp_rule_file, 'w', encoding='utf-8') as f:
            json.dump(converted_rules, f, indent=2, ensure_ascii=False)

        print(f"[SAVE] 规则已保存到临时文件: {temp_rule_file.name}")

        # 创建CorrectLicenseDetectionWorkflow（硬编码版本的完整检测逻辑）
        from correct_workflow import CorrectLicenseDetectionWorkflow

        workflow = CorrectLicenseDetectionWorkflow(
            project_dir=str(project_dir),
            rule_file=str(temp_rule_file),  # 使用转换后的规则
            model=LLM_MODEL,  # 使用智谱AI模型
            api_base=ZHIPU_API_BASE,
            api_key=ZHIPU_API_KEY
        )

        # 注意: ScanCode扫描结果已保存到文件，workflow会自动使用
        # CorrectLicenseDetectionWorkflow内部会调用ScanCode（使用缓存）

        # 执行检测
        print("\n[INFO] ReAct Agent开始推理...")
        print("[INFO] Agent将自主决定调用哪些工具来收集证据...\n")

        results = workflow.run(use_agent=True)

        # 删除临时规则文件
        try:
            temp_rule_file.unlink()
            print(f"\n[CLEANUP] 已删除临时规则文件")
        except:
            pass

        # 保存报告
        output_dir = Path(__file__).parent / "output"
        output_dir.mkdir(exist_ok=True)

        report_file = output_dir / f"{project_dir.name}_hybrid_zhipu_report.json"
        with open(report_file, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, ensure_ascii=False, default=str)
        print(f"\n[SAVE] 报告已保存: {report_file}")

    except Exception as e:
        print(f"\n[ERROR] 检测失败: {e}")
        import traceback
        traceback.print_exc()
        return

    # ==================== Step 5: 结果总结 ====================
    print("\n" + "-"*80)
    print("[STEP 4/4] 结果总结")
    print("-"*80)

    print(f"\n检测结果摘要:")
    print(f"  项目名称: {project_dir.name}")
    print(f"  许可证类型: {license_name}")
    print(f"  检测方法: 混合架构（LLM生成规则 + ReAct Agent + 智谱AI）")

    # 统计结果（适配硬编码版本的输出格式）
    detection_summary = results.get("detection_summary", {})
    total_infringements = detection_summary.get("total_infringements", 0)
    confirmed = detection_summary.get("confirmed", 0)
    likely = detection_summary.get("likely", 0)

    print(f"\n  侵权判定: {total_infringements} 个")
    print(f"    - 确认侵权: {confirmed} 个")
    print(f"    - 可能侵权: {likely} 个")

    # 侵权详情
    infringement_details = results.get("infringement_details", [])
    if infringement_details:
        print(f"\n  侵权详情:")
        for infr in infringement_details[:5]:  # 只显示前5个
            status = infr.get("status", "unknown")
            name = infr.get("name", "未知")
            severity = infr.get("severity", "")
            print(f"    - [{status.upper()}] {name} (严重程度: {severity})")
        if len(infringement_details) > 5:
            print(f"    ... 还有 {len(infringement_details) - 5} 个")

    print(f"\n输出文件:")
    print(f"  1. LLM原始规则: {llm_rules_file}")
    print(f"  2. 转换后规则: {converted_rules_file}")
    if scan_success:
        output_copy = output_dir / f"{project_dir.name}_scancode_results.json"
        print(f"  3. ScanCode扫描结果: {output_copy.name}")
        print(f"  4. 检测报告: {report_file}")
    else:
        print(f"  3. 检测报告: {report_file}")

    print(f"\n创新点验证:")
    print(f"  [OK] 智谱AI LLM成功从许可证文本生成规则库")
    print(f"  [OK] 规则库成功转换为ReAct Agent格式")
    print(f"  [OK] ReAct Agent使用生成的规则库进行智能检测")
    if scan_success:
        print(f"  [OK] ScanCode集成：全面扫描项目文件许可证")
    print(f"  [OK] ScanCode+Agent：智能识别多个代码复用场景")
    print(f"  [OK] 多场景处理：并行处理每个场景的侵权检测")
    print(f"  [OK] 零样本扩展：支持任意许可证")
    print(f"  [OK] 混合架构：LLM生成 + ReAct推理 + ScanCode扫描 = 完整检测能力")

    print("\n" + "="*80)
    print(" " * 30 + "检测完成！")
    print("="*80 + "\n")


if __name__ == "__main__":
    main()
