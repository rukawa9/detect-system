"""
动态许可证检测Agent - 创新点实现

功能：基于LLM生成的规则库，动态检测许可证侵权
优势：支持任意许可证，无需硬编码规则
"""

import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from anthropic import Anthropic
from datetime import datetime

# 导入工具函数
import sys
sys.path.insert(0, str(Path(__file__).parent))
from license_detection_agent import LicenseDetectionAgent


class DynamicLicenseAgent:
    """
    动态许可证检测Agent

    与传统Agent的区别：
    - 传统：硬编码规则（rules_enhanced.json）
    - 动态：LLM生成的规则库（任意许可证）
    """

    def __init__(
        self,
        license_rules: Dict,
        project_dir: Path,
        api_key: Optional[str] = None
    ):
        """
        初始化动态Agent

        Args:
            license_rules: LLM生成的规则库
            project_dir: 项目目录
            api_key: Anthropic API密钥
        """
        self.rules = license_rules
        self.project_dir = Path(project_dir)
        self.client = Anthropic(api_key=api_key)

        # 创建传统Agent实例（用于复用工具）
        self.base_agent = LicenseDetectionAgent(
            project_dir=str(project_dir),
            license_type=license_rules["license_metadata"]["id"],
            rules=license_rules
        )

        # 存储检测结果
        self.collected_evidences = []
        self.identified_scenarios = []
        self.detected_infringements = []

        print(f"\n{'='*70}")
        print(f"[DYNAMIC AGENT] 初始化")
        print('='*70)
        print(f"项目目录: {self.project_dir}")
        print(f"许可证: {self.rules['license_metadata']['name']}")

    def detect_all(self) -> Dict:
        """
        执行完整的检测流程

        Returns:
            检测报告，包含场景、证据、侵权、建议
        """
        print(f"\n{'='*70}")
        print(f"[DYNAMIC AGENT] 开始检测")
        print('='*70)

        # Step 1: 识别适用场景
        self.identified_scenarios = self._identify_scenarios()
        print(f"\n[SCENARIOS] 识别到 {len(self.identified_scenarios)} 个场景")

        # Step 2: 对每个场景收集证据
        all_evidences = []
        for scenario in self.identified_scenarios:
            print(f"\n  处理场景: {scenario['name']}")
            scenario_evidences = self._collect_evidences_for_scenario(scenario)
            all_evidences.extend(scenario_evidences)

        self.collected_evidences = all_evidences
        print(f"\n[EVIDENCES] 收集到 {len(all_evidences)} 个证据")

        # Step 3: 判定侵权
        self.detected_infringements = self._judge_infringements()
        print(f"\n[INFRINGEMENTS] 检测到 {len(self.detected_infringements)} 个侵权")

        # Step 4: 生成建议
        recommendations = self._generate_recommendations()

        # Step 5: 构建报告
        report = {
            "metadata": {
                "project_name": self.project_dir.name,
                "license": self.rules["license_metadata"],
                "detection_time": datetime.now().isoformat(),
                "detection_method": "Dynamic Agent (LLM-generated rules)"
            },
            "scenarios": self.identified_scenarios,
            "evidences": all_evidences,
            "infringements": self.detected_infringements,
            "recommendations": recommendations,
            "summary": {
                "total_scenarios": len(self.identified_scenarios),
                "total_evidences": len(all_evidences),
                "confirmed_infringements": len([
                    i for i in self.detected_infringements
                    if i["status"] == "confirmed"
                ]),
                "likely_infringements": len([
                    i for i in self.detected_infringements
                    if i["status"] == "likely"
                ])
            }
        }

        return report

    def _identify_scenarios(self) -> List[Dict]:
        """
        识别适用的复用场景

        使用LLM判断规则库中定义的场景是否适用于当前项目
        """
        scenarios = []

        # 获取项目基本信息
        project_info = self._get_project_info()

        # 构建Prompt
        scenarios_list = self.rules.get("reuse_scenarios", [])

        for scenario_def in scenarios_list:
            # 使用LLM判断场景是否适用
            is_applicable = self._judge_scenario_applicability(
                scenario_def,
                project_info
            )

            if is_applicable["matches"]:
                scenarios.append({
                    **scenario_def,
                    "applicable_reason": is_applicable["reason"],
                    "confidence": is_applicable.get("confidence", 0.8)
                })
                print(f"  ✓ {scenario_def['name']}: {is_applicable['reason']}")
            else:
                print(f"  ✗ {scenario_def['name']}: 不适用")

        return scenarios

    def _get_project_info(self) -> Dict:
        """获取项目基本信息"""
        info = {
            "project_name": self.project_dir.name,
            "files": list(self.project_dir.rglob("*"))[:50],  # 限制数量
        }

        # 检查关键文件
        key_files = {
            "requirements.txt": False,
            "package.json": False,
            "pom.xml": False,
            "CMakeLists.txt": False,
            "Makefile": False,
            "LICENSE": False
        }

        for file in key_files.keys():
            key_files[file] = (self.project_dir / file).exists()

        info["key_files"] = key_files

        # 统计文件类型
        file_extensions = {}
        for file in self.project_dir.rglob("*"):
            if file.is_file():
                ext = file.suffix.lower()
                file_extensions[ext] = file_extensions.get(ext, 0) + 1

        info["file_extensions"] = dict(sorted(
            file_extensions.items(),
            key=lambda x: x[1],
            reverse=True
        )[:10])  # 只保留前10个

        return info

    def _judge_scenario_applicability(
        self,
        scenario_def: Dict,
        project_info: Dict
    ) -> Dict:
        """
        使用LLM判断场景是否适用

        Args:
            scenario_def: 场景定义
            project_info: 项目信息

        Returns:
            {"matches": bool, "reason": str, "confidence": float}
        """
        prompt = f"""
你是一个软件架构专家。请判断当前项目是否符合给定的代码复用场景。

## 项目信息

项目名称: {project_info['project_name']}

关键文件:
{json.dumps(project_info['key_files'], indent=2)}

文件类型分布:
{json.dumps(project_info['file_extensions'], indent=2)}

## 场景定义

场景ID: {scenario_def['scenario_id']}
场景名称: {scenario_def['name']}
场景描述: {scenario_def['description']}

检测条件:
{json.dumps(scenario_def.get('detection_conditions', []), indent=2)}

## 任务

请判断当前项目是否符合上述场景。考虑：
1. 检测条件是否满足
2. 文件类型分布是否支持
3. 关键文件是否存在

输出JSON格式：
{{
  "matches": true/false,
  "reason": "判断理由（1-2句话）",
  "confidence": 0.0-1.0
}}
"""
        try:
            response = self.client.messages.create(
                model="claude-sonnet-4-20250514",
                max_tokens=500,
                temperature=0,
                messages=[{"role": "user", "content": prompt}]
            )

            result_text = response.content[0].text

            # 提取JSON
            json_match = re.search(r'\{.+}', result_text, re.DOTALL)
            if json_match:
                result = json.loads(json_match.group(0))
                return result

        except Exception as e:
            print(f"    [ERROR] 场景判断失败: {e}")

        # Fallback: 基于规则简单判断
        return self._fallback_scenario_judgment(scenario_def, project_info)

    def _fallback_scenario_judgment(
        self,
        scenario_def: Dict,
        project_info: Dict
    ) -> Dict:
        """回退方案：基于规则简单判断场景"""
        conditions = scenario_def.get('detection_conditions', [])
        matches_count = 0

        for condition in conditions:
            # 简单的关键词匹配
            if 'requirements.txt' in condition and project_info['key_files'].get('requirements.txt'):
                matches_count += 1
            if 'package.json' in condition and project_info['key_files'].get('package.json'):
                matches_count += 1
            if 'CMakeLists.txt' in condition and project_info['key_files'].get('CMakeLists.txt'):
                matches_count += 1
            if 'Makefile' in condition and project_info['key_files'].get('Makefile'):
                matches_count += 1

        # 如果满足至少一个条件，认为场景适用
        matches = matches_count > 0

        return {
            "matches": matches,
            "reason": f"满足 {matches_count}/{len(conditions)} 个检测条件",
            "confidence": 0.6 if matches else 0.4
        }

    def _collect_evidences_for_scenario(self, scenario: Dict) -> List[Dict]:
        """
        为指定场景收集证据

        Args:
            scenario: 场景定义

        Returns:
            该场景的证据列表
        """
        scenario_id = scenario["scenario_id"]
        evidences = []

        # 找到适用于此场景的侵权行为
        applicable_infringements = [
            infr for infr in self.rules.get("infringements", [])
            if scenario_id in infr.get("applicable_scenarios", [])
        ]

        # 为每个侵权行为收集所需证据
        for infringement in applicable_infringements:
            for evidence_req in infringement.get("evidences_required", []):
                # 调用工具收集证据
                evidence = self._collect_evidence(evidence_req)
                if evidence:
                    evidences.append(evidence)

        return evidences

    def _collect_evidence(self, evidence_req: Dict) -> Optional[Dict]:
        """
        收集单个证据

        Args:
            evidence_req: 证据要求定义

        Returns:
            证据字典，如果收集失败返回None
        """
        tool_name = evidence_req["tool_to_use"]

        try:
            # 调用基础Agent的工具方法
            tool_method = getattr(self.base_agent, tool_name, None)
            if tool_method is None:
                print(f"    [SKIP] 工具不存在: {tool_name}")
                return None

            # 调用工具
            print(f"    [TOOL] 调用: {tool_name}")
            result = tool_method()

            # 判断结果是否符合预期
            matches = self._check_if_matches_expected(
                result,
                evidence_req["expected_result"]
            )

            # 提取证据值
            evidence_value = self._extract_evidence_value(result, evidence_req["expected_result"])

            return {
                "evidence_id": evidence_req["evidence_id"],
                "name": evidence_req["name"],
                "description": evidence_req["description"],
                "tool_used": tool_name,
                "result": result,
                "expected_result": evidence_req["expected_result"],
                "matches": matches,
                "value": evidence_value,
                "confidence": evidence_req.get("weight", 0.8) if matches else 0.3
            }

        except Exception as e:
            print(f"    [ERROR] 证据收集失败: {e}")
            return None

    def _check_if_matches_expected(
        self,
        result: str,
        expected_result: str
    ) -> bool:
        """检查工具结果是否符合预期"""
        result_lower = result.lower()

        # 预期结果映射
        if "found_binary" in expected_result:
            return "found" in result_lower or "检测到" in result_lower or "binary" in result_lower

        if "no_public_source" in expected_result:
            return "不是" in result_lower or "not" in result_lower or "未找到" in result_lower

        if "missing_copyright" in expected_result or "missing" in expected_result:
            return "缺少" in result_lower or "missing" in result_lower or "84%" in result_lower

        if "found_gpl" in expected_result:
            return "gpl" in result_lower or "found" in result_lower

        if "found_restrictive" in expected_result:
            return "限制" in result_lower or "restrictive" in result_lower

        # 默认：认为匹配
        return True

    def _extract_evidence_value(self, result: str, expected_result: str) -> str:
        """从工具结果中提取证据值"""
        if "found_binary" in expected_result:
            return "true" if "found" in result.lower() or "检测到" in result else "false"

        if "missing_copyright" in expected_result:
            return "missing_copyright" if "缺少" in result or "missing" in result.lower() else "present"

        if "no_public_source" in expected_result:
            return "true" if "不是" in result or "not" in result.lower() else "false"

        # 默认：返回结果的前50个字符
        return result[:50]

    def _judge_infringements(self) -> List[Dict]:
        """
        基于收集的证据判定侵权

        Returns:
            检测到的侵权列表
        """
        infringements = []

        for infringement_def in self.rules.get("infringements", []):
            # 找到支持该侵权的证据
            supporting_evidences = [
                ev for ev in self.collected_evidences
                if ev["matches"] and ev["evidence_id"] in [
                    e["evidence_id"] for e in infringement_def.get("evidences_required", [])
                ]
            ]

            if not supporting_evidences:
                continue

            # 计算侵权概率
            probability = self._calculate_infringement_probability(
                infringement_def,
                supporting_evidences
            )

            # 判定状态
            threshold = infringement_def.get("threshold", 0.7)
            if probability >= threshold:
                status = "confirmed"
            elif probability >= threshold - 0.15:
                status = "likely"
            else:
                status = "unlikely"

            infringements.append({
                **infringement_def,
                "status": status,
                "probability": probability,
                "supporting_evidences": supporting_evidences,
                "evidence_count": len(supporting_evidences)
            })

        return infringements

    def _calculate_infringement_probability(
        self,
        infringement_def: Dict,
        supporting_evidences: List[Dict]
    ) -> float:
        """计算侵权概率"""
        combination_rule = infringement_def.get("combination_rule", "WEIGHTED_SUM")

        if combination_rule == "AND":
            # AND规则：所有必需证据都必须存在
            required_evidences = [
                e for e in infringement_def.get("evidences_required", [])
                if e.get("required", False)
            ]
            found_required = [
                ev for ev in supporting_evidences
                if ev["evidence_id"] in [e["evidence_id"] for e in required_evidences]
            ]

            if len(found_required) < len(required_evidences):
                return 0.0

            # 所有必需证据都存在，取最小置信度
            return min(ev["confidence"] for ev in supporting_evidences)

        elif combination_rule == "OR":
            # OR规则：任一证据存在即可
            return max(ev["confidence"] for ev in supporting_evidences)

        else:  # WEIGHTED_SUM
            # 加权求和
            total_weight = 0.0
            weighted_sum = 0.0

            for ev in supporting_evidences:
                # 找到该证据的权重
                weight = 1.0
                for e in infringement_def.get("evidences_required", []):
                    if e["evidence_id"] == ev["evidence_id"]:
                        weight = e.get("weight", 1.0)
                        break

                weighted_sum += ev["confidence"] * weight
                total_weight += weight

            if total_weight > 0:
                return weighted_sum / total_weight
            else:
                return 0.0

    def _generate_recommendations(self) -> List[str]:
        """生成修复建议"""
        recommendations = []

        for infringement in self.detected_infringements:
            if infringement["status"] not in ["confirmed", "likely"]:
                continue

            # 基于侵权类型生成建议
            infr_name = infringement["name"]
            legal_basis = infringement.get("legal_basis", "")

            if "未提供相应源代码" in infr_name or "source code" in infr_name.lower():
                recommendations.append(
                    f"对于 '{infr_name}'：如果分发二进制文件，必须提供完整、可构建的源代码及其获取方式（{legal_basis}）"
                )
            elif "未以等效许可证开源" in infr_name or "license" in infr_name.lower():
                recommendations.append(
                    f"对于 '{infr_name}'：将整个项目以等效许可证（{self.rules['license_metadata']['name']}）开源"
                )
            elif "版权声明" in infr_name or "copyright" in infr_name.lower():
                recommendations.append(
                    f"对于 '{infr_name}'：保留原始版权和许可证声明，不得删除或修改（{legal_basis}）"
                )
            elif "进一步限制" in infr_name or "restriction" in infr_name.lower():
                recommendations.append(
                    f"对于 '{infr_name}'：移除与许可证冲突的限制性条款（{legal_basis}）"
                )
            else:
                recommendations.append(
                    f"对于 '{infr_name}'：请遵循许可证要求进行修复（{legal_basis}）"
                )

        return recommendations

    def print_report(self, report: Dict):
        """打印检测报告"""
        print(f"\n{'='*70}")
        print(f"[REPORT] 动态许可证检测报告")
        print('='*70)

        print(f"\n项目信息:")
        print(f"  项目名称: {report['metadata']['project_name']}")
        print(f"  许可证: {report['metadata']['license']['name']}")
        print(f"  检测时间: {report['metadata']['detection_time']}")

        print(f"\n识别场景 ({report['summary']['total_scenarios']}个):")
        for scenario in report['scenarios']:
            print(f"  ✓ [{scenario['scenario_id']}] {scenario['name']}")
            print(f"    {scenario.get('applicable_reason', '')}")

        print(f"\n收集证据 ({report['summary']['total_evidences']}个):")
        for evidence in report['evidences'][:10]:  # 只显示前10个
            status = "✓" if evidence['matches'] else "✗"
            print(f"  {status} [{evidence['evidence_id']}] {evidence['name']}")
            print(f"    值: {evidence['value']}")

        if len(report['evidences']) > 10:
            print(f"  ... 还有 {len(report['evidences']) - 10} 个证据")

        print(f"\n检测结果:")
        print(f"  确认侵权: {report['summary']['confirmed_infringements']}个")
        print(f"  可能侵权: {report['summary']['likely_infringements']}个")

        print(f"\n侵权详情:")
        for infr in report['infringements']:
            status_icon = "✓" if infr['status'] == "confirmed" else "?"
            print(f"  {status_icon} [{infr['infringement_id']}] {infr['name']}")
            print(f"    状态: {infr['status']}")
            print(f"    概率: {infr['probability']:.2f}")
            print(f"    证据: {infr['evidence_count']}个")

        if report['recommendations']:
            print(f"\n建议:")
            for i, rec in enumerate(report['recommendations'], 1):
                print(f"  {i}. {rec}")

        print(f"\n{'='*70}\n")

    def save_report(self, report: Dict, output_file: str):
        """保存报告到JSON文件"""
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        print(f"[SAVE] 报告已保存: {output_file}")


def test_dynamic_agent():
    """测试动态Agent"""
    # 加载GPL规则
    rules_file = Path("rules_generated_GPL_3_0.json")

    if not rules_file.exists():
        print(f"[ERROR] 规则文件不存在，请先运行 license_rule_generator.py")
        return

    with open(rules_file, 'r', encoding='utf-8') as f:
        rules = json.load(f)

    # 创建动态Agent
    agent = DynamicLicenseAgent(
        license_rules=rules,
        project_dir=Path("E:/BiShe/comfyui-online-serverless-master")
    )

    # 执行检测
    report = agent.detect_all()

    # 打印报告
    agent.print_report(report)

    # 保存报告
    agent.save_report(
        report,
        "dynamic_detection_report.json"
    )

    return report


if __name__ == "__main__":
    test_dynamic_agent()
