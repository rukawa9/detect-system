"""
规则格式转换器
将LLM生成的规则库转换为硬编码版本期望的格式（6.json格式）
"""

from typing import Dict, List


class RuleConverter:
    """将LLM生成的规则转换为ReAct Agent使用的格式"""

    # 场景名称到ID的映射（匹配硬编码版本的期望）
    SCENARIO_NAME_MAPPING = {
        # GPL-3.0 场景
        "依赖库/组件复用": "01",
        "Dependency Library/Component Reuse": "01",
        "依赖库复用": "01",  # LLM生成的名称
        "Dependency Library Reuse": "01",
        "二进制分发": "03",
        "Binary Distribution": "03",
        "源代码片段/算法复制": "02",
        "Source Code Fragment/Algorithm Copying": "02",
        "源代码片段复制": "02",  # LLM生成的名称
        "Source Code Fragment Copying": "02",
        "源代码复制": "02",  # 另一种LLM生成的名称
        "Source Code Copying": "02",
        "修改与衍生作品": "04",
        "Modification and Derivative Works": "04",
        "衍生作品": "04",
        "衍生作品创建": "04",
        "Derivative Works": "04",
        "静态链接": "05",
        "Static Linking": "05",
        "动态链接": "06",
        "Dynamic Linking": "06",

        # 通用场景（如果名称不匹配）
        "二进制聚合分发": "03",
        "静态链接库复用": "05",
        "动态链接库复用": "06",
        "修改库本身": "04",
    }

    def _get_prefix(self, license_id: str) -> str:
        """根据许可证类型确定场景ID前缀"""
        upper = license_id.upper()
        if "LGPL" in upper:
            return "LGPLSCENARIO"
        elif "GPL" in upper:
            return "GPLSCENARIO"
        elif "APACHE" in upper:
            return "APACHESCENARIO"
        elif "MIT" in upper:
            return "MITSCENARIO"
        else:
            return "GPLSCENARIO"

    def _allocate_scenario_ids(self, license_id: str, scenario_defs: List[Dict]) -> Dict[str, str]:
        """
        为所有场景分配唯一ID，避免冲突

        策略：
        1. 优先使用 SCENARIO_NAME_MAPPING 中的映射值
        2. 如果映射值已被占用，递增分配新编号
        3. 未在映射表中的场景名，也递增分配

        Args:
            license_id: 许可证ID
            scenario_defs: 场景定义列表

        Returns:
            {原始scenario_id: 分配后的场景ID} 映射
        """
        prefix = self._get_prefix(license_id)
        used_numbers = set()
        result = {}

        # 第一轮：给映射表中存在的场景分配编号
        for s_def in scenario_defs:
            name = s_def.get("name", "")
            original_id = s_def.get("scenario_id", "")
            preferred = self.SCENARIO_NAME_MAPPING.get(name)

            if preferred:
                number = int(preferred)
                # 如果编号已被占用，往后找空位
                while number in used_numbers:
                    number += 1
                used_numbers.add(number)
                result[original_id] = f"{prefix}_{number:02d}"
            else:
                # 标记待分配
                result[original_id] = None

        # 第二轮：给未映射的场景分配编号（找最小的空闲编号）
        next_number = 1
        for original_id in result:
            if result[original_id] is None:
                while next_number in used_numbers:
                    next_number += 1
                used_numbers.add(next_number)
                result[original_id] = f"{prefix}_{next_number:02d}"
                next_number += 1

        return result

    def convert_to_hardcoded_format(
        self,
        llm_rules: Dict,
        license_id: str = None
    ) -> Dict:
        """
        将LLM生成的规则库转换为6.json格式

        Args:
            llm_rules: LLM生成的规则库
            license_id: 许可证ID

        Returns:
            6.json格式的规则库
        """
        if license_id is None:
            license_id = llm_rules["license_metadata"]["id"]

        # 转换后的规则库
        converted_rules = {
            license_id: {
                "codereusescenarios": []
            }
        }

        # 1. 预先为所有场景分配唯一ID（避免冲突）
        all_scenario_defs = llm_rules.get("reuse_scenarios", [])
        scenario_id_map = self._allocate_scenario_ids(license_id, all_scenario_defs)

        # 2. 转换场景和侵权行为
        scenario_map = {}  # 用于存储场景和其对应的侵权行为

        # 构建场景到侵权行为的映射
        for infringement in llm_rules.get("infringements", []):
            applicable_scenarios = infringement.get("applicable_scenarios", [])

            for scenario_id in applicable_scenarios:
                if scenario_id not in scenario_map:
                    # 找到对应的场景定义
                    scenario_def = next(
                        (s for s in all_scenario_defs
                         if s.get("scenario_id") == scenario_id),
                        None
                    )

                    if scenario_def:
                        # 使用预分配的唯一ID
                        mapped_scenario_id = scenario_id_map.get(
                            scenario_id,
                            f"{self._get_prefix(license_id)}_99"
                        )

                        scenario_map[scenario_id] = {
                            "scenarioid": mapped_scenario_id,
                            "name": scenario_def["name"],
                            "description": scenario_def["description"],
                            "scenario_verification": scenario_def.get("scenario_verification"),
                            "infringement_pairs": []
                        }

                # 添加侵权行为到场景
                if scenario_id in scenario_map:
                    infringement_pair = {
                        "infringement": {
                            "infringementid": infringement["infringement_id"],
                            "name": infringement["name"],
                            "description": infringement["description"],
                            "threshold": infringement.get("threshold", 0.7),
                            "combination_rule": infringement.get("combination_rule", "WEIGHTED_SUM"),
                            "gate_checks": infringement.get("gate_checks", []),
                            "evidences": []
                        }
                    }

                    # 转换证据
                    for evidence in infringement.get("evidences_required", []):
                        converted_evidence = {
                            "evidenceid": evidence["evidence_id"],
                            "name": evidence["name"],
                            "description": evidence.get("description", ""),
                            "tool": evidence["tool_to_use"],
                            "expected_result": evidence["expected_result"],
                            "confidence": evidence.get("weight", 0.8),  # 使用weight作为confidence
                            "weight": evidence.get("weight", 1.0),
                            "required": evidence.get("required", True),
                            "check_method": evidence.get("description", ""),
                            "tool_hint": f"使用{evidence['tool_to_use']}工具检查"
                        }
                        infringement_pair["infringement"]["evidences"].append(converted_evidence)

                    scenario_map[scenario_id]["infringement_pairs"].append(infringement_pair)

        # 2. 将所有场景添加到规则库
        for scenario_id, scenario_data in scenario_map.items():
            converted_rules[license_id]["codereusescenarios"].append(scenario_data)

        # 3. 如果没有生成任何场景，创建一个默认场景
        if not converted_rules[license_id]["codereusescenarios"]:
            print("[WARNING] LLM未生成有效场景，创建默认场景")
            converted_rules[license_id]["codereusescenarios"] = self._create_default_scenarios(llm_rules)

        return converted_rules

    def _create_default_scenarios(self, llm_rules: Dict) -> List[Dict]:
        """创建默认场景（当LLM未生成有效场景时）"""
        license_id = llm_rules["license_metadata"]["id"]

        # 创建默认场景
        default_scenario = {
            "scenarioid": f"DEFAULT_SCENARIO_{license_id}",
            "name": "通用代码复用",
            "description": "检测一般的许可证合规性问题",
            "infringement_pairs": []
        }

        # 为每个侵权行为创建默认映射
        for infringement in llm_rules.get("infringements", []):
            infringement_pair = {
                "infringement": {
                    "infringementid": infringement["infringement_id"],
                    "name": infringement["name"],
                    "description": infringement["description"],
                    "threshold": infringement.get("threshold", 0.7),
                    "combination_rule": infringement.get("combination_rule", "WEIGHTED_SUM"),
                    "gate_checks": infringement.get("gate_checks", []),
                    "evidences": []
                }
            }

            for evidence in infringement.get("evidences_required", []):
                converted_evidence = {
                    "evidenceid": evidence["evidence_id"],
                    "name": evidence["name"],
                    "description": evidence.get("description", ""),
                    "tool": evidence["tool_to_use"],
                    "expected_result": evidence["expected_result"],
                    "confidence": evidence.get("weight", 0.8),
                    "weight": evidence.get("weight", 1.0),
                    "required": evidence.get("required", True),
                    "check_method": evidence.get("description", ""),
                    "tool_hint": f"使用{evidence['tool_to_use']}工具检查"
                }
                infringement_pair["infringement"]["evidences"].append(converted_evidence)

            default_scenario["infringement_pairs"].append(infringement_pair)

        return [default_scenario]


def test_converter():
    """测试转换器"""
    # 示例LLM生成的规则
    llm_rules = {
        "license_metadata": {
            "id": "GPL-3.0",
            "name": "GNU General Public License v3.0"
        },
        "reuse_scenarios": [
            {
                "scenario_id": "SCENARIO_BINARY_DISTRIB",
                "name": "二进制分发",
                "description": "当以二进制形式分发软件时"
            },
            {
                "scenario_id": "SCENARIO_SOURCE_CODE_REUSE",
                "name": "源代码片段/算法复制",
                "description": "直接复制代码片段或算法"
            }
        ],
        "infringements": [
            {
                "infringement_id": "INFRING_NO_SOURCE",
                "name": "未提供相应源代码",
                "description": "分发二进制时未提供完整、可构建的源代码",
                "threshold": 0.7,
                "combination_rule": "AND",
                "applicable_scenarios": ["SCENARIO_BINARY_DISTRIB"],
                "evidences_required": [
                    {
                        "evidence_id": "EVID_BINARY_EXISTS",
                        "name": "Binary Distribution Exists",
                        "description": "检测到二进制文件分发",
                        "tool_to_use": "check_binary_files",
                        "expected_result": "found_binary_files",
                        "weight": 1.0,
                        "required": True
                    }
                ]
            },
            {
                "infringement_id": "INFRING_DISTRIBUTION_WITHOUT_LICENSE",
                "name": "未附许可证分发",
                "description": "分发时未附带GPL许可证",
                "threshold": 0.8,
                "combination_rule": "OR",
                "applicable_scenarios": ["SCENARIO_BINARY_DISTRIB", "SCENARIO_SOURCE_CODE_REUSE"],
                "evidences_required": [
                    {
                        "evidence_id": "EVID_LICENSE_NOT_PROVIDED",
                        "name": "License Not Provided",
                        "description": "未在分发中提供许可证文本",
                        "tool_to_use": "check_license_file",
                        "expected_result": "license_is_not_gpl",
                        "weight": 1.0,
                        "required": True
                    }
                ]
            }
        ]
    }

    converter = RuleConverter()
    converted = converter.convert_to_hardcoded_format(llm_rules)

    import json
    print(json.dumps(converted, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    test_converter()
