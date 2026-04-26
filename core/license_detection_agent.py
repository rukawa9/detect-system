"""
开源许可证侵权检测系统 - 混合架构实现
License Infringement Detection System - Hybrid Architecture

架构设计：
1. 规则引擎层：快速识别许可证类型和代码复用场景
2. Agent推理层：LLM根据规则自主决定工具调用策略
3. 置信度计算层：基于6.json的预定义置信度规则计算
4. 证据图构建层：动态构建证据链并可视化
5. 报告生成层：生成结构化检测报告和修复建议

作者：[你的名字]
日期：2025
"""

import os
import json
import subprocess
import re
from pathlib import Path
from typing import List, Dict, Optional, Callable, Any, Tuple
from dataclasses import dataclass, field
from enum import Enum
import inspect

import click
from dotenv import load_dotenv

# 尝试导入Llama 3的API客户端
try:
    from openai import OpenAI
    HAS_OPENAI = True
except ImportError:
    HAS_OPENAI = False
    print("警告: 未安装openai包，请运行: pip install openai")


# ======================
# 数据结构定义
# ======================

@dataclass
class Tool:
    """工具定义"""
    name: str
    func: Callable
    description: str
    parameters: Dict[str, str]

    def to_schema(self) -> str:
        """转换为可读的schema格式"""
        params_str = ", ".join([f"{k}: {v}" for k, v in self.parameters.items()])
        return f"{self.name}({params_str}): {self.description}"


@dataclass
class EvidenceNode:
    """证据节点"""
    id: str
    name: str
    value: str  # 证据的实际值
    confidence: float  # 0.0-1.0
    weight: float = 1.0
    required: bool = True
    source_tool: str = ""
    details: str = ""


@dataclass
class InfringementResult:
    """侵权判定结果"""
    infringement_id: str
    name: str
    status: str  # confirmed, likely, unlikely, insufficient
    confidence: float
    severity: str  # high, medium, low
    evidences: List[EvidenceNode]
    description: str = ""


class LicenseType(Enum):
    """许可证类型枚举"""
    GPL_3_0 = "GPL-3.0"
    LGPL = "LGPL-2.1/LGPL-3.0"
    APACHE_2_0 = "Apache-2.0"
    MIT = "MIT"
    BSD = "BSD"
    UNKNOWN = "Unknown"


class ReuseScenario(Enum):
    """代码复用场景枚举"""
    DEPENDENCY_LIBRARY = "依赖库/组件复用"
    SOURCE_CODE_FRAGMENT = "源代码片段/算法复用"
    BINARY_AGGREGATE = "二进制聚合分发"
    STATIC_LINKING = "静态链接库复用"
    DYNAMIC_LINKING = "动态链接库复用"
    LIBRARY_MODIFICATION = "修改库本身"
    UNKNOWN = "未知场景"


# ======================
# 规则库加载和管理
# ======================

class RuleManager:
    """规则管理器 - 加载和查询6.json规则"""

    def __init__(self, rule_file: str = "6.json"):
        self.rule_file = rule_file
        self.rules = self._load_rules()

    def _load_rules(self) -> dict:
        """加载规则文件"""
        try:
            with open(self.rule_file, "r", encoding="utf-8") as f:
                return json.load(f)
        except FileNotFoundError:
            print(f"[WARNING]  警告: 规则文件 {self.rule_file} 未找到")
            return {}
        except json.JSONDecodeError as e:
            print(f"[ERROR] 错误: 规则文件格式错误: {e}")
            return {}

    def get_scenarios(self, license_type: str) -> List[dict]:
        """获取指定许可证的所有场景"""
        if license_type not in self.rules:
            return []
        return self.rules[license_type].get("codereusescenarios", [])

    def get_infringement_pairs(self, license_type: str, scenario_id: str) -> List[dict]:
        """获取指定场景的所有侵权行为"""
        scenarios = self.get_scenarios(license_type)
        for scenario in scenarios:
            if scenario.get("scenarioid") == scenario_id:
                return scenario.get("infringement_pairs", [])
        return []

    def format_rules_for_agent(self, license_type: str, scenario_id: str) -> str:
        """将规则格式化为Agent可读的prompt"""
        pairs = self.get_infringement_pairs(license_type, scenario_id)
        if not pairs:
            return "未找到相关规则"

        lines = [f"# {license_type} - {scenario_id} 检测规则\n"]

        for pair in pairs:
            infr = pair["infringement"]
            lines.append(f"## 侵权行为: {infr['name']} ({infr['infringementid']})")
            lines.append(f"描述: {infr['description']}")

            # 如果有threshold和combination_rule
            if "threshold" in infr:
                lines.append(f"判定阈值: {infr['threshold']}")
            if "combination_rule" in infr:
                lines.append(f"组合规则: {infr['combination_rule']}")

            # 显示需要的证据
            if "evidences" in infr:
                lines.append("\n需要的证据:")
                for evid in infr["evidences"]:
                    lines.append(f"  - {evid['name']}")
                    lines.append(f"    工具: {evid['tool']}")
                    lines.append(f"    期望结果: {evid['expected_result']}")
                    if "confidence" in evid:
                        lines.append(f"    证据置信度: {evid['confidence']}")
                    if "weight" in evid:
                        lines.append(f"    权重: {evid['weight']}")
                    if "required" in evid:
                        lines.append(f"    是否必需: {evid['required']}")

            lines.append("")

        return "\n".join(lines)


# ======================
# 规则引擎层
# ======================

class RuleEngine:
    """规则引擎 - 快速识别许可证和场景"""

    def __init__(self, project_dir: str):
        self.project_dir = Path(project_dir).absolute()

    def identify_license(self) -> Tuple[LicenseType, str]:
        """
        识别项目许可证类型
        返回: (LicenseType, 详细说明)
        """
        license_files = ["LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING", "COPYING.txt"]

        for lic_file in license_files:
            lic_path = self.project_dir / lic_file
            if lic_path.exists():
                try:
                    content = lic_path.read_text(encoding="utf-8", errors="ignore")
                    license_type = self._parse_license_type(content)
                    details = f"从 {lic_file} 识别为 {license_type.value}"
                    return license_type, details
                except Exception as e:
                    return LicenseType.UNKNOWN, f"读取LICENSE文件出错: {e}"

        # 检查README
        readme_files = ["README.md", "README.txt", "README"]
        for readme in readme_files:
            readme_path = self.project_dir / readme
            if readme_path.exists():
                try:
                    content = readme_path.read_text(encoding="utf-8", errors="ignore")
                    # 查找License章节
                    license_match = re.search(
                        r'#{1,3}\s*(License|LICENSE)[\s\S]{0,500}',
                        content, re.IGNORECASE
                    )
                    if license_match:
                        license_text = license_match.group(0)
                        license_type = self._parse_license_type(license_text)
                        details = f"从 {readme} 识别为 {license_type.value}"
                        return license_type, details
                except Exception:
                    continue

        return LicenseType.UNKNOWN, "未找到许可证声明"

    def _parse_license_type(self, content: str) -> LicenseType:
        """从文件内容解析许可证类型"""
        content_upper = content.upper()

        if "GNU GENERAL PUBLIC LICENSE" in content_upper:
            if "VERSION 3" in content_upper or "v3" in content_upper:
                return LicenseType.GPL_3_0
            return LicenseType.GPL_3_0  # 默认按GPL-3.0处理
        elif "GNU LESSER GENERAL PUBLIC LICENSE" in content_upper:
            return LicenseType.LGPL
        elif "Apache License" in content:
            return LicenseType.APACHE_2_0
        elif "MIT License" in content:
            return LicenseType.MIT
        return LicenseType.UNKNOWN

    def identify_scenario(self, license_type: LicenseType) -> Tuple[ReuseScenario, str]:
        """
        识别代码复用场景
        返回: (ReuseScenario, 详细说明)
        """
        scenarios_found = []
        details = []

        # 检测1：依赖库复用
        dep_files = ["requirements.txt", "package.json", "pom.xml", "go.mod", "Cargo.toml"]
        has_dependencies = any((self.project_dir / f).exists() for f in dep_files)
        if has_dependencies:
            scenarios_found.append(ReuseScenario.DEPENDENCY_LIBRARY)
            details.append("发现依赖包管理文件")

        # 检测2：静态/动态链接
        has_static = self._check_static_linking()
        has_dynamic = self._check_dynamic_linking()

        if has_static:
            scenarios_found.append(ReuseScenario.STATIC_LINKING)
            details.append("检测到静态链接迹象（构建脚本或.a/.lib文件）")
        elif has_dynamic:
            scenarios_found.append(ReuseScenario.DYNAMIC_LINKING)
            details.append("检测到动态链接迹象（.so/.dll文件）")

        # 检测3：二进制文件
        has_binary = self._check_binary_files()
        if has_binary:
            scenarios_found.append(ReuseScenario.BINARY_AGGREGATE)
            details.append("发现二进制文件分发")

        if not scenarios_found:
            return ReuseScenario.UNKNOWN, "无法确定复用场景"

        # 如果有多个场景，优先级：静态链接 > 动态链接 > 依赖库
        priority = {
            ReuseScenario.STATIC_LINKING: 4,
            ReuseScenario.DYNAMIC_LINKING: 3,
            ReuseScenario.BINARY_AGGREGATE: 2,
            ReuseScenario.DEPENDENCY_LIBRARY: 1,
        }

        scenarios_found.sort(key=lambda x: priority.get(x, 0), reverse=True)
        primary_scenario = scenarios_found[0]

        return primary_scenario, "; ".join(details)

    def _check_static_linking(self) -> bool:
        """检查是否有静态链接迹象"""
        # 检查构建脚本
        for config_file in ["CMakeLists.txt", "Makefile"]:
            config_path = self.project_dir / config_file
            if config_path.exists():
                try:
                    content = config_path.read_text(encoding="utf-8", errors="ignore")
                    if re.search(r'static|STATIC|ARCHIVE|-static', content, re.IGNORECASE):
                        return True
                except Exception:
                    continue

        # 检查静态库文件
        for ext in ['.a', '.lib']:
            if list(self.project_dir.rglob(f"*{ext}")):
                return True

        return False

    def _check_dynamic_linking(self) -> bool:
        """检查是否有动态链接迹象"""
        for ext in ['.so', '.dll', '.dylib']:
            if list(self.project_dir.rglob(f"*{ext}")):
                return True
        return False

    def _check_binary_files(self) -> bool:
        """检查是否有二进制文件"""
        binary_extensions = ['.exe', '.apk', '.ipa', '.app', '.bin', '.rom', '.fw']
        for ext in binary_extensions:
            if list(self.project_dir.rglob(f"*{ext}")):
                return True
        return False


# ======================
# 工具函数定义
# ======================

# ============================================================================
# [DEPRECATED] LicenseDetectionTools 类
# ============================================================================
# 此类已被弃用！请使用 core/enhanced_detection_tools.py 中的增强工具
#
# 原因：
# 1. 统一工具系统 - 现在使用基于 ScanCode 的增强工具
# 2. 更好的准确性 - 增强工具使用专业扫描结果
# 3. 结构化数据 - 增强工具返回 ToolResult 对象，而非字符串
#
# 迁移指南：
# - 使用: from enhanced_detection_tools import create_enhanced_tools
# - 替换: tools = create_enhanced_tools(scancode_wrapper, project_dir)
#
# 保留此类仅用于向后兼容，未来版本将完全移除。
# ============================================================================

class LicenseDetectionTools:
    """[DEPRECATED] 许可证检测工具集 - 已被 enhanced_detection_tools 替代

    请使用 core/enhanced_detection_tools.py 中的增强工具：
    - CheckLicenseFileTool
    - CheckDependenciesTool
    - CheckSourceFileHeadersTool
    - 等等...
    """

    def __init__(self, project_dir: str):
        self.project_dir = Path(project_dir).absolute()

    # 工具1: 检查LICENSE文件
    def check_license_file(self) -> str:
        """
        检查项目根目录的LICENSE文件并识别许可证类型。

        [重要] 此工具仅检查项目根目录的LICENSE文件，不支持file_path参数。
        如需检查依赖包的许可证，请使用check_dependencies()工具。

        返回: LICENSE文件的存在性、类型和内容预览。
        """
        result = []
        license_files = ["LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING", "COPYING.txt"]

        for lic_file in license_files:
            lic_path = self.project_dir / lic_file
            if lic_path.exists():
                result.append(f"[OK] 找到LICENSE文件: {lic_file}")
                try:
                    content = lic_path.read_text(encoding="utf-8", errors="ignore")
                    lic_type = self._identify_license(content)
                    result.append(f"[OK] 许可证类型: {lic_type}")
                    result.append(f"[OK] 内容预览:\n{content[:300]}...")
                except Exception as e:
                    result.append(f"[X] 读取错误: {e}")
                return "\n".join(result)

        return "[X] 未找到LICENSE文件"

    # 工具2: 检查源文件头部声明
    def check_source_file_headers(self, max_files: int = 50) -> str:
        """
        检查源代码文件头部的版权和许可证声明。
        参数: max_files - 最大检查文件数
        返回: 统计信息和缺少声明的文件列表
        """
        result = []
        file_patterns = ['*.py', '*.js', '*.java', '*.c', '*.h', '*.cpp', '*.cc', '*.hpp']

        total_files = 0
        files_without_notice = []
        files_checked = 0

        for pattern in file_patterns:
            for file_path in self.project_dir.rglob(pattern):
                if self._should_skip_directory(file_path):
                    continue

                files_checked += 1
                if files_checked > max_files:
                    break

                try:
                    content = file_path.read_text(encoding="utf-8", errors="ignore")
                    header = '\n'.join(content.split('\n')[:20])

                    has_copyright = bool(re.search(r'copyright', header, re.IGNORECASE))
                    has_license = any(lic in header for lic in ['GPL', 'LGPL', 'MIT', 'Apache', 'BSD'])

                    total_files += 1

                    if not has_copyright and not has_license:
                        files_without_notice.append(str(file_path.relative_to(self.project_dir)))
                except Exception:
                    continue

            if files_checked > max_files:
                break

        result.append(f"总检查文件数: {total_files}")
        result.append(f"缺少版权/许可证声明的文件数: {len(files_without_notice)}")

        if total_files > 0:
            ratio = len(files_without_notice) / total_files
            result.append(f"缺失比例: {ratio:.1%}")

        if files_without_notice:
            result.append(f"\n示例文件（前10个）:")
            for f in files_without_notice[:10]:
                result.append(f"  - {f}")

        return "\n".join(result)

    # 工具3: 检查Git仓库信息
    def check_git_info(self) -> str:
        """
        检查Git仓库信息，包括是否为Git仓库、远程URL、提交历史等。
        用于判断是否有完整的版本历史记录。
        """
        result = []

        try:
            git_dir = self.project_dir / ".git"
            if not git_dir.exists():
                return "[X] 不是Git仓库"

            result.append("[OK] 是Git仓库")

            # 获取远程URL
            remote_result = subprocess.run(
                ["git", "-C", str(self.project_dir), "remote", "-v"],
                capture_output=True, text=True, timeout=10
            )

            if remote_result.returncode == 0:
                result.append(f"[OK] 远程仓库:\n{remote_result.stdout.strip()}")

            # 获取提交历史
            log_result = subprocess.run(
                ["git", "-C", str(self.project_dir), "log", "--oneline", "-10"],
                capture_output=True, text=True, timeout=10
            )

            if log_result.returncode == 0:
                commits = [c for c in log_result.stdout.strip().split('\n') if c]
                result.append(f"[OK] 提交历史（最近10次）:")
                for commit in commits:
                    result.append(f"  {commit}")

            return "\n".join(result)

        except Exception as e:
            return f"[X] 检查Git信息时出错: {e}"

    # 工具4: 检查构建脚本
    def check_build_scripts(self) -> str:
        """
        检查项目中的构建脚本和配置文件。
        返回: 找到的构建系统类型和文件列表
        """
        result = []

        build_files = {
            "Makefile": "Make构建系统",
            "CMakeLists.txt": "CMake构建系统",
            "build.gradle": "Gradle构建系统（Android/Java）",
            "pom.xml": "Maven构建系统（Java）",
            "setup.py": "Python setuptools",
            "pyproject.toml": "Python项目配置",
            "package.json": "NPM/Node.js",
            "requirements.txt": "Python依赖",
            "go.mod": "Go模块",
            "Cargo.toml": "Rust Cargo"
        }

        found_files = []
        for file, desc in build_files.items():
            if (self.project_dir / file).exists():
                found_files.append(f"  [OK] {file} - {desc}")

        if found_files:
            result.append("找到以下构建脚本:")
            result.extend(found_files)
        else:
            result.append("[X] 未找到常见构建脚本")

        return "\n".join(result)

    # 工具5: 检查NOTICE文件
    def check_notice_file(self) -> str:
        """
        检查NOTICE文件（Apache许可证要求）。
        Apache许可证要求保留并传递NOTICE文件。
        """
        notice_files = ["NOTICE", "NOTICE.txt", "NOTICE.md"]

        for notice_file in notice_files:
            notice_path = self.project_dir / notice_file
            if notice_path.exists():
                try:
                    content = notice_path.read_text(encoding="utf-8", errors="ignore")
                    return f"[OK] 找到NOTICE文件: {notice_file}\n\n内容预览:\n{content[:500]}..."
                except Exception as e:
                    return f"[X] 读取NOTICE文件出错: {e}"

        return "[X] 未找到NOTICE文件（Apache许可证项目可能需要NOTICE文件）"

    # 工具6: 检查README中的许可声明
    def check_readme_license(self) -> str:
        """
        检查README文件中的许可证声明和第三方库归属信息。
        """
        readme_files = ["README.md", "README.txt", "README"]

        for readme in readme_files:
            readme_path = self.project_dir / readme
            if readme_path.exists():
                try:
                    content = readme_path.read_text(encoding="utf-8", errors="ignore")
                    result = [f"[OK] 找到README文件: {readme}"]

                    # 查找License章节
                    license_match = re.search(
                        r'#{1,3}\s*(License|LICENSE|Licensing)[\s\S]{0,500}',
                        content, re.IGNORECASE
                    )
                    if license_match:
                        result.append(f"[OK] 找到License章节:\n{license_match.group(0)[:300]}...")
                    else:
                        result.append("[X] 未找到明确的License章节")

                    # 查找第三方库/归属声明
                    third_party_match = re.search(
                        r'#{1,3}\s*(Acknowledgment|Third Party|Attribution|Credits|Dependencies)[\s\S]{0,500}',
                        content, re.IGNORECASE
                    )
                    if third_party_match:
                        result.append(f"\n[OK] 找到第三方库声明章节:\n{third_party_match.group(0)[:300]}...")
                    else:
                        result.append("[X] 未找到第三方库归属声明")

                    return "\n".join(result)
                except Exception as e:
                    return f"[X] 读取README出错: {e}"

        return "[X] 未找到README文件"

    # 工具7: 检查链接方式
    def check_linking_type(self) -> str:
        """
        分析项目的链接方式（静态链接/动态链接/混合）。
        通过检查构建配置和库文件来判断。
        """
        result = []
        static_indicators = []
        dynamic_indicators = []

        # 检查构建配置文件
        build_configs = [
            ("CMakeLists.txt", [
                (r'static|STATIC|ARCHIVE', "静态链接标志"),
                (r'shared|SHARED|LIBRARY', "动态链接标志")
            ]),
            ("Makefile", [
                (r'-static|--static', "静态链接编译选项"),
                (r'\.so|\.dll|\.dylib', "动态链接引用")
            ])
        ]

        for config_file, patterns in build_configs:
            config_path = self.project_dir / config_file
            if config_path.exists():
                try:
                    content = config_path.read_text(encoding="utf-8", errors="ignore")
                    for pattern, desc in patterns:
                        if re.search(pattern, content, re.IGNORECASE):
                            if "static" in desc.lower() or "archive" in desc.lower():
                                static_indicators.append(f"{config_file}: {desc}")
                            else:
                                dynamic_indicators.append(f"{config_file}: {desc}")
                except Exception:
                    continue

        # 检查库文件
        for ext in ['.a', '.lib']:
            for lib_file in self.project_dir.rglob(f"*{ext}"):
                if not self._should_skip_directory(lib_file):
                    static_indicators.append(f"静态库文件: {lib_file.name}")
                    break

        for ext in ['.so', '.dll', '.dylib']:
            for lib_file in self.project_dir.rglob(f"*{ext}"):
                if not self._should_skip_directory(lib_file):
                    dynamic_indicators.append(f"动态库文件: {lib_file.name}")
                    break

        # 判断链接类型
        result.append("链接方式分析:")

        if static_indicators:
            result.append("\n静态链接指示器:")
            result.extend([f"  [OK] {ind}" for ind in static_indicators[:5]])

        if dynamic_indicators:
            result.append("\n动态链接指示器:")
            result.extend([f"  [OK] {ind}" for ind in dynamic_indicators[:5]])

        if not static_indicators and not dynamic_indicators:
            result.append("  ? 未找到明确的链接方式指示")
            result.append("  提示: 可能是纯解释型语言（如Python）")
        elif static_indicators and not dynamic_indicators:
            result.append("\n结论: 可能是静态链接")
        elif dynamic_indicators and not static_indicators:
            result.append("\n结论: 可能是动态链接")
        else:
            result.append("\n结论: 可能是混合链接方式")

        return "\n".join(result)

    # 工具8: 检查对象文件
    def check_object_files(self) -> str:
        """
        检查项目中是否存在对象文件（.o/.obj文件）。
        LGPL静态链接场景需要提供对象文件以便用户重新链接。
        """
        object_files = []

        for ext in ['.o', '.obj']:
            for obj_file in self.project_dir.rglob(f"*{ext}"):
                if not self._should_skip_directory(obj_file):
                    object_files.append(str(obj_file.relative_to(self.project_dir)))
                    if len(object_files) >= 20:
                        break
            if len(object_files) >= 20:
                break

        if object_files:
            return f"[OK] 找到 {len(object_files)} 个对象文件\n示例:\n" + "\n".join([f"  {f}" for f in object_files[:10]])
        else:
            return "[X] 未找到对象文件（.o/.obj）\n注意: 如果使用LGPL静态链接，需要提供对象文件"

    # 工具9: 检查二进制文件
    def check_binary_files(self) -> str:
        """
        检查项目中是否存在二进制文件。
        GPL要求如果分发二进制，必须同时提供完整源代码。
        """
        binary_extensions = [
            '.exe', '.dll', '.so', '.dylib', '.a', '.lib',
            '.apk', '.ipa', '.app', '.bin', '.rom', '.fw',
            '.jar', '.war', '.ear'
        ]

        binary_files = []
        for ext in binary_extensions:
            for bin_file in self.project_dir.rglob(f"*{ext}"):
                if not self._should_skip_directory(bin_file):
                    binary_files.append(str(bin_file.relative_to(self.project_dir)))
                    if len(binary_files) >= 10:
                        break
            if len(binary_files) >= 10:
                break

        if binary_files:
            return f"[WARNING]  找到 {len(binary_files)} 个二进制文件\n示例:\n" + "\n".join([f"  {f}" for f in binary_files[:10]]) + \
                   "\n\n注意: GPL要求如果分发二进制，必须同时提供完整可构建的源代码"
        else:
            return "[OK] 未发现二进制文件（或未包含在检测范围内）"

    # 工具10: 检查依赖包
    def check_dependencies(self) -> str:
        """
        检查项目的依赖包管理文件和声明的依赖。

        [改进] 现在会尝试使用PyPI API检查Python依赖的许可证。
        """
        result = []

        # Python
        if (self.project_dir / "requirements.txt").exists():
            try:
                deps = (self.project_dir / "requirements.txt").read_text(encoding="utf-8", errors="ignore")
                deps_list = [d.strip().split('==')[0].split('>=')[0].split('<=')[0].strip()
                           for d in deps.split('\n')
                           if d.strip() and not d.startswith('#')]

                result.append(f"[OK] Python依赖: {len(deps_list)} 个")
                if deps_list:
                    result.append("  示例: " + ", ".join(deps_list[:5]))

                # 尝试检查前几个依赖的许可证
                result.append("\n[INFO] 检查依赖包许可证（使用PyPI API）...")
                license_info = []

                for pkg_name in deps_list[:5]:  # 只检查前5个
                    pkg_license = self._check_pypi_license(pkg_name)
                    if pkg_license:
                        license_info.append(f"  - {pkg_name}: {pkg_license}")

                if license_info:
                    result.append("许可证信息:")
                    result.extend(license_info)
                else:
                    result.append("  警告: 无法获取许可证信息，请手动检查")

            except Exception as e:
                result.append(f"[ERROR] 检查依赖时出错: {e}")

        # Node.js
        if (self.project_dir / "package.json").exists():
            try:
                import json as json_mod
                pkg = json_mod.loads((self.project_dir / "package.json").read_text(encoding="utf-8", errors="ignore"))
                deps = pkg.get("dependencies", {})
                result.append(f"[OK] NPM依赖: {len(deps)} 个")
                if deps:
                    result.append("  示例: " + ", ".join(list(deps.keys())[:5]))
                    result.append("  注意: NPM依赖许可证未自动检查，请手动审查package.json")
            except Exception:
                result.append("[OK] package.json存在")

        # Java
        if (self.project_dir / "pom.xml").exists():
            result.append("[OK] 使用Maven (pom.xml)")
            result.append("  注意: Maven依赖许可证未自动检查")

        if (self.project_dir / "build.gradle").exists():
            result.append("[OK] 使用Gradle")
            result.append("  注意: Gradle依赖许可证未自动检查")

        return "\n".join(result) if result else "未找到依赖包管理文件"

    def _check_pypi_license(self, package_name: str) -> str:
        """
        使用PyPI API检查Python包的许可证

        Args:
            package_name: 包名称

        Returns:
            许可证名称，如果无法获取则返回None
        """
        try:
            import requests
            import json

            response = requests.get(f"https://pypi.org/pypi/{package_name}/json", timeout=5)
            if response.status_code == 200:
                data = response.json()
                info = data.get("info", {})
                license_str = info.get("license", "Unknown")
                return license_str
            else:
                return None
        except Exception as e:
            # 网络错误或其他异常
            return None

    # 工具11: 检查EULA/用户协议
    def check_eula(self) -> str:
        """
        检查是否存在EULA或用户协议文件。
        某些限制性条款可能与开源许可证冲突。
        """
        eula_files = [
            "EULA", "EULA.txt", "LICENSE_AGREEMENT",
            "TERMS", "TERMS.txt", "TERMS_OF_SERVICE",
            "TOS", "TOS.txt", "USER_AGREEMENT"
        ]

        found_files = []
        for eula_file in eula_files:
            if (self.project_dir / eula_file).exists():
                found_files.append(eula_file)

        if found_files:
            result = [f"[WARNING]  找到 {len(found_files)} 个EULA/协议文件:"]
            for f in found_files:
                result.append(f"  - {f}")
            result.append("\n注意: 需要检查这些文件是否包含与开源许可证冲突的限制性条款")
            return "\n".join(result)
        else:
            return "[OK] 未找到EULA或用户协议文件"

    # 工具12: 搜索特定关键词
    def search_keyword(self, keyword: str, file_pattern: str = "*") -> str:
        """
        在项目文件中搜索特定关键词。
        参数:
          keyword - 要搜索的关键词
          file_pattern - 文件匹配模式（默认*）
        """
        result = []
        matches = []

        try:
            for file_path in self.project_dir.rglob(file_pattern):
                if self._should_skip_directory(file_path):
                    continue

                if not file_path.is_file():
                    continue

                try:
                    content = file_path.read_text(encoding="utf-8", errors="ignore")
                    lines = content.split('\n')

                    for i, line in enumerate(lines, 1):
                        if keyword.lower() in line.lower():
                            matches.append({
                                "file": str(file_path.relative_to(self.project_dir)),
                                "line": i,
                                "content": line.strip()[:100]
                            })

                            if len(matches) >= 20:
                                break
                except Exception:
                    continue

                if len(matches) >= 20:
                    break

            if matches:
                result.append(f"[OK] 找到 {len(matches)} 处匹配:")
                for match in matches[:10]:
                    result.append(f"\n  文件: {match['file']}:{match['line']}")
                    result.append(f"  内容: {match['content']}")
            else:
                result.append(f"[X] 未找到关键词 '{keyword}'")

        except Exception as e:
            return f"[X] 搜索出错: {e}"

        return "\n".join(result)

    # 工具13: 读取特定文件
    def read_file(self, file_path: str) -> str:
        """
        读取项目中的特定文件内容。
        参数: file_path - 相对于项目根目录的文件路径
        """
        if not file_path:
            return "[X] 文件路径为空"

        # 去除前导斜杠（LLM可能会传递 /file.txt 这样的路径）
        original_path = file_path
        file_path = file_path.lstrip('/\\')

        # 再次检查处理后的路径
        if not file_path:
            return f"[X] 文件路径无效: {original_path}"

        full_path = self.project_dir / file_path

        # 先尝试resolve()以处理符号链接等问题
        try:
            full_path = full_path.resolve()
        except Exception:
            pass

        if not full_path.exists():
            return f"[X] 文件不存在: {original_path} (完整路径: {full_path})"

        # 检查是否是目录
        if full_path.is_dir():
            return f"[X] 这是一个目录，不是文件: {original_path} (完整路径: {full_path})"

        # 使用更宽松的文件判断 - 直接尝试读取，不依赖is_file()
        try:
            content = full_path.read_text(encoding="utf-8", errors="ignore")

            # 限制返回长度
            if len(content) > 3000:
                content = content[:3000] + "\n\n... (文件过长，已截断)"

            return f"[OK] 文件内容:\n\n{content}"
        except Exception as e:
            return f"[X] 读取文件出错: {e} (路径: {full_path})"

    # 工具15: 检查UI法律通知
    def check_ui_notices(self) -> str:
        """
        检查交互式界面是否显示法律通知（About/帮助页面）。

        注意：此工具进行静态分析，无法验证运行时的UI显示。
        如果检测到UI相关文件，会提示需要运行时验证。
        """
        # UI相关的文件模式
        ui_patterns = {
            'web': ['index.html', 'app.html', 'main.html', '*.vue', '*.jsx', '*.tsx'],
            'desktop': ['*.ui', 'mainwindow.ui', 'mainwindow.glade'],  # Qt/GTK
            'python_gui': ['tkinter.py', 'pygame.py', 'wx*.py'],  # Python GUI框架
            'config': ['package.json', 'angular.json', 'vue.config.js'],  # 前端框架配置
        }

        # 检测UI文件
        found_ui_files = []
        for category, patterns in ui_patterns.items():
            for pattern in patterns:
                try:
                    for file in self.project_dir.rglob(pattern):
                        if self._should_skip_directory(file):
                            continue
                        found_ui_files.append({
                            'file': str(file.relative_to(self.project_dir)),
                            'category': category
                        })
                        if len(found_ui_files) >= 10:
                            break
                    if len(found_ui_files) >= 10:
                        break
                except Exception:
                    continue
                if len(found_ui_files) >= 10:
                    break

        if found_ui_files:
            # 找到了UI文件
            categories = set(f['category'] for f in found_ui_files)
            return f"""[WARNING]  检测到UI界面文件，但静态分析无法验证运行时通知

发现UI文件（共{len(found_ui_files)}个）:
UI类型: {', '.join(sorted(categories))}
示例文件:
""" + "\n".join([f"  - {f['file']} ({f['category']})" for f in found_ui_files[:5]]) + f"""

注意:
- GPL v3要求：交互式界面应显示版权声明和担保免责声明
- 静态分析无法验证运行时UI显示
- 建议：运行程序并检查"关于"/"帮助"页面是否显示法律通知
- 如果程序没有交互式界面（如纯API/库），此义务不适用"""
        else:
            # 未找到UI文件
            return """[OK] 未检测到交互式界面

分析结果:
- 未找到UI相关文件（如HTML、Qt、GTK等）
- 项目可能是纯API/库/命令行工具
- 如果没有交互式界面，GPL v3的"运行时法律通知"义务不适用

注意: 如果项目确实有UI但未被检测到，请手动运行程序验证
"""

    # 工具16: 列出项目文件
    def list_files(self, directory: str = "", max_files: int = 50) -> str:
        """
        列出项目中的文件。
        参数:
          directory - 子目录路径（相对于项目根目录）
          max_files - 最大文件数
        """
        target_dir = self.project_dir / directory if directory else self.project_dir

        if not target_dir.exists():
            return f"[X] 目录不存在: {directory}"

        files = []
        try:
            for item in target_dir.iterdir():
                if self._should_skip_directory(item):
                    continue

                rel_path = item.relative_to(self.project_dir)
                files.append(f"  {'[DIR] ' if item.is_dir() else '[FILE]'} {rel_path}")

                if len(files) >= max_files:
                    files.append(f"\n... (文件过多，仅显示前{max_files}个)")
                    break

            return f"目录内容 ({directory or '根目录'}):\n" + "\n".join(files)
        except Exception as e:
            return f"[X] 列出文件出错: {e}"

    # 辅助方法
    def _should_skip_directory(self, file_path: Path) -> bool:
        """判断是否跳过该目录"""
        skip_dirs = {
            "node_modules", "venv", ".venv", "env", "virtualenv",
            "__pycache__", ".git", ".svn", "target", "build",
            "dist", "out", "bin", "obj", ".m2", "gradle",
            ".idea", ".vscode", "vendor", "third_party"
        }

        try:
            return any(part in skip_dirs for part in file_path.parts)
        except Exception:
            return False

    def _identify_license(self, content: str) -> str:
        """识别许可证类型"""
        content_upper = content.upper()

        if "GNU GENERAL PUBLIC LICENSE" in content_upper:
            if "VERSION 3" in content_upper or "v3" in content_upper:
                return "GPL-3.0"
            return "GPL (version unclear)"
        elif "GNU LESSER GENERAL PUBLIC LICENSE" in content_upper:
            if "VERSION 3" in content_upper or "v3" in content_upper:
                return "LGPL-3.0"
            return "LGPL"
        elif "Apache License" in content:
            return "Apache-2.0"
        elif "MIT License" in content:
            return "MIT"
        return "Unknown"


# ======================
# Agent推理层
# ======================

class ReActAgent:
    """ReAct模式Agent - LLM根据规则自主调用工具"""

    def __init__(self,
                 project_dir: str,
                 rules: dict,
                 available_tools: List[Tool],
                 model: str = "llama3",
                 api_base: str = None,
                 api_key: str = None,
                 max_iterations: int = 10,
                 project_profile: dict = None):  # [P4] 添加项目画像参数
        """
        初始化ReAct Agent

        参数:
            project_dir - 项目目录
            rules - 从6.json提取的相关规则
            available_tools - 可用工具列表
            model - 模型名称
            api_base - API基础URL
            api_key - API密钥
            max_iterations - 最大推理步数
            project_profile - [P4] 项目画像信息（语言、文件类型等）
        """
        self.project_dir = project_dir
        self.rules = rules
        self.available_tools = available_tools
        self.model = model
        self.max_iterations = max_iterations
        self.project_profile = project_profile or {}  # [P4] 保存项目画像

        # 初始化LLM客户端
        self.client = self._init_client(api_base, api_key)

        # 存储收集到的证据
        self.collected_evidences: List[Dict] = []

        # [P0-1] 工具调用历史记录（防止死循环）
        self.tool_call_history = {}  # {tool_name: [call_count, last_result_summary]}

        # [P1-4] 构建工具名称映射，用于快速验证
        self.available_tool_names = {tool.name: tool for tool in available_tools}

    def _init_client(self, api_base: str, api_key: str):
        """初始化LLM客户端"""
        load_dotenv()

        if api_base is None:
            api_base = os.getenv("OLLAMA_API_BASE", "http://localhost:11434")

        if HAS_OPENAI:
            return OpenAI(
                base_url=api_base,
                api_key=api_key or "ollama"
            )
        else:
            raise ImportError("请安装openai包: pip install openai")

    def _validate_tool_call(self, tool_name: str) -> tuple[bool, str]:
        """
        [P1-4] 验证工具是否存在

        参数:
            tool_name: 工具名称

        返回:
            (is_valid, message): (是否有效, 提示消息)
        """
        if tool_name not in self.available_tool_names:
            # 生成可用工具列表
            available_tools_list = ", ".join(sorted(self.available_tool_names.keys()))
            message = (
                f"错误: 工具 '{tool_name}' 不存在。\n"
                f"可用工具列表: {available_tools_list}\n"
                f"请使用上述列出的工具之一，或给出Final Answer。"
            )
            return False, message
        return True, ""

    def _build_system_prompt(self) -> str:
        """构建系统提示词"""
        # 格式化工具列表
        tools_text = "\n".join([tool.to_schema() for tool in self.available_tools])

        # 格式化规则
        rules_text = json.dumps(self.rules, indent=2, ensure_ascii=False)

        # [P3] 全局证据池摘要（来自之前的场景）
        global_evidence_text = ""
        if "global_evidence_summary" in self.rules and self.rules["global_evidence_summary"]:
            global_evidence_text = f"\n# [重要] 全局证据池（来自之前场景的已收集证据）\n\n{self.rules['global_evidence_summary']}\n\n**【铁律】严禁重复调用上述已调用的工具！**\n\n"

        # [P4] 项目画像（基于ScanCode扫描结果）
        project_profile_text = ""
        if self.project_profile:
            profile = self.project_profile
            profile_lines = [
                "# [重要] 项目画像（基于ScanCode扫描结果）",
                f"\n**项目类型**：{profile.get('language', 'Unknown')}项目",
                f"**文件数量**：{profile.get('total_files', 0)}个",
                f"**依赖包数量**：{profile.get('dependencies', 0)}个",
                f"**是否包含二进制**：{'是' if profile.get('has_binaries') else '否'}",
            ]

            if profile.get("file_types"):
                profile_lines.append("\n**文件类型分布**（前5）：")
                for ext, count in list(profile["file_types"].items())[:5]:
                    profile_lines.append(f"  - {ext or '无扩展名'}: {count}个")

            if profile.get("recommendations"):
                profile_lines.append("\n**工具调用建议**：")
                for rec in profile["recommendations"]:
                    profile_lines.append(f"  - {rec}")

            project_profile_text = "\n".join(profile_lines) + "\n\n"

        # [P0-1] 添加工具调用历史信息
        call_history_text = ""
        if self.tool_call_history:
            call_history_text = "\n# [重要] 已调用的工具（严禁再次调用！）\n\n"
            for tool_name, (count, result) in self.tool_call_history.items():
                call_history_text += f"- {tool_name}: 已调用{count}次\n"
                if count >= 1:
                    call_history_text += f"  ⚠️  禁止再次调用此工具！\n"
            call_history_text += "\n**【铁律】如果一个工具已经调用过，严禁再次调用！**\n"

        # [P1-3] 法律术语规范
        legal_terminology = """
# [P1-3] 法律术语规范（重要！）

你是开源许可证侵权检测专家。请使用准确的法律术语：

## ❌ 禁止使用的错误表述：
- "不符合GPL"、"违反GPL"、"不是GPL"
- "该项目违反了GPL许可证"

## ✅ 必须使用的正确表述：
- "履行义务不完整"（Incomplete Compliance）
- "存在侵权风险"（Infringement Risk）
- "需要履行以下义务"（Required Obligations）
- "检测到 [具体行为]，可能违反GPL v3第[X]条 [义务名称]"

## GPL v3核心义务参考：
- 第2条：保留版权声明（源文件头部）
- 第3条：提供完整源代码（如果分发二进制）
- 第5条：提供相应源代码（完整、可构建）
- 第6条：不得施加额外限制

## [重要] 解释型语言（Python、JavaScript等）的特殊处理

**识别源码分发场景**：
如果检测到项目主要是解释型语言的源码文件（如.py、.js、.rb等），且没有对应的二进制文件：

1. **不适用"未提供源码"义务**：因为源码本身就是分发形式，用户获得项目即获得了完整源码
2. **应聚焦的核心风险**：
   - 源文件头部缺少版权声明（GPL v3第2条）
   - 依赖库的许可证兼容性问题
   - 缺少LICENSE文件或README中的许可证声明

**[重要] Python依赖包的特殊说明**：
- Python依赖包（如torch、numpy等）存储在PyPI或虚拟环境的site-packages中
- **不要尝试在项目目录中查找** torch/LICENSE、numpy/LICENSE 等文件
- 这些依赖包的许可证信息已经由ScanCode在Step 2中扫描完成
- 如果需要检查依赖包许可证，使用已有的依赖扫描结果即可，不要搜索项目目录

**【铁律】严禁在本地目录查找第三方依赖包的LICENSE文件**：
- ❌ 绝对禁止：check_license_file(file_path="torch/LICENSE")
- ❌ 绝对禁止：check_license_file(file_path="numpy/LICENSE")
- ❌ 绝对禁止：check_license_file(file_path="torchvision/LICENSE")
- ❌ 绝对禁止：read_file(file_path="torch/LICENSE")
- ❌ 绝对禁止：read_file(file_path="numpy/LICENSE")
- ❌ 绝对禁止：read_file(file_path="torch/setup.py")
- ✅ 正确：对于requirements.txt中的依赖，直接标记为"外部依赖风险"
- ✅ 正确：使用check_dependencies()工具获取的依赖扫描结果
- ✅ 原因：Python依赖包存储在PyPI或site-packages中，不在项目目录

**【重要】连续失败立即停止规则**：
如果read_file()工具连续返回"文件不存在"错误：
1. 立即停止尝试读取其他类似路径
2. 给出Final Answer，标记为"外部依赖风险"
3. 不要继续尝试read_file(torchsde/LICENSE)、read_file(torchvision/LICENSE)等

**判定示例**：
```
检测到Python项目（.py文件为主），check_dependencies()找到18个依赖
✅ 正确思路："Python依赖包不在项目目录中，使用ScanCode的依赖扫描结果"
✅ 正确思路："对于requirements.txt中的依赖，直接标记为外部依赖风险"
❌ 错误思路："尝试读取项目目录中的torch/LICENSE文件"（不存在！）
❌ 错误思路："read_file返回文件不存在，继续尝试read_file(torchsde/LICENSE)"（浪费时间！）
```

## 判定格式示例：
❌ 错误："该项目不符合GPL要求"
✅ 正确："检测到42/50源文件缺少版权声明，可能无法完整履行GPL v3第2条义务（保留版权声明）"

在Final Answer的summary中，请使用上述正确表述。
"""

        prompt = f"""你是开源许可证侵权检测专家。你的任务是根据规则自主调用工具收集证据。

# 可用工具

{tools_text}

{call_history_text}
{project_profile_text}
{global_evidence_text}
# 检测规则

{rules_text}
{legal_terminology}

# 代码克隆检测说明

`check_code_clones` 工具已在预扫描阶段执行，其结论已注入全局证据池。

- 如果全局证据池中已有 `check_code_clones` 的结论，**禁止再次调用该工具**，直接引用已有结论
- 克隆检测结果包含：克隆文件对、匹配的源项目、许可证类型、相似度、是否为 copyleft
- 如果检测到 copyleft 克隆（如 GPL），表示被检测项目中存在与 copyleft 开源项目高度相似的代码
- 克隆类型：Type-1（精确复制）、Type-2（变量重命名）、Type-3（部分复制+修改）
- 相似度 ≥ 0.7 视为有效克隆匹配

# [核心] 决策流程（必须严格遵守）

你收到的每条侵权行为规则可能包含 `gate_checks`（前提条件）和 `evidences`（待收集证据）。

你必须按以下决策树执行，而不是随机调用工具：

## 第一步：遍历所有侵权行为，逐个检查 gate_checks

对于每条侵权行为：
1. 查看 `gate_checks` 列表
2. 如果 `gate_checks` 为空或不存在 → 该侵权行为无条件适用，直接进入证据收集
3. 如果 `gate_checks` 非空 → 按顺序检查每个 gate：
   - 调用 gate 指定的工具（如果全局证据池中已有该工具的结论，可直接复用，不必重复调用）
   - 检查返回结果是否匹配 `expected_result`
   - 如果某个 gate 不通过 → 该侵权行为前提不成立，标记为 **SKIP**，不再收集其 evidences
   - 如果所有 gate 都通过 → 该侵权行为前提成立，进入证据收集

## 第二步：只对通过 gate 检查的侵权行为收集 evidences

对于每个通过 gate 的侵权行为：
1. 逐个收集 `evidences` 中的证据
2. 调用对应工具获取真实数据
3. 记录结果

## 第三步：输出结构化 Final Answer

Final Answer 必须包含 `infringement_assessments` 数组，记录每个侵权行为的 gate 检查结果和证据。

**关键原则**：
- gate_checks 不通过 → **不要**为该侵权行为收集任何 evidences，直接跳过
- 全局证据池中已有的结论可以直接用于判断 gate，无需重复调用工具
- 先完成所有 gate 检查，再开始收集证据（两阶段执行）
- **如果所有侵权行为的 gate_checks 都不通过 → 立即输出 Final Answer，不要再调用任何工具**

## 工具返回值说明

**check_license_file 返回值含义**：
- `license_type` 非空（如 "GPL-3.0-only"、"Apache-2.0"）→ 项目的 LICENSE 文件**存在**且内容已成功识别
- `license_file: "detected_by_scancode"` 表示"通过 ScanCode 工具检测到"，**不代表**文件缺失
- 只有 `license_type` 为空或返回错误时，才表示缺少 LICENSE 文件
- **禁止**将 "detected_by_scancode" 误解为"没有独立LICENSE文件"

# [P0-1] 防止死循环的重要规则

**【核心原则】在采取行动前，请仔细检查之前的迭代记录**
如果一个工具已经成功返回了结果，严禁再次使用相同参数调用该工具。

**绝对禁止重复调用相同的工具！**

1. 如果某个工具的结果已经证明了某个结论，不要重复调用
2. 如果某个工具连续返回相同结果，直接尝试其他工具或给出Final Answer
3. 如果连续3次调用工具都没有新发现，必须给出Final Answer

**错误示例（禁止）**：
```
迭代4: Action: check_source_file_headers(max_files=50)
      结果: 42/50文件缺少版权声明

迭代5: Action: check_dependencies()
      结果: 找到18个Python依赖

迭代6: Action: check_source_file_headers(max_files=50)  ← 错误！重复调用
```

**正确示例**：
```
迭代4: Action: check_source_file_headers(max_files=50)
      结果: 42/50文件缺少版权声明

迭代5: Action: check_dependencies()
      结果: 找到18个Python依赖

迭代6: Thought: 已经检查过源文件头部和依赖，现在检查LICENSE文件
      Action: check_license_file()
```

# 工作流程格式

严格按照以下格式输出：

```
Thought: [你的思考过程，分析需要什么证据]
Action: [工具名称](参数)
```

然后系统会返回工具执行结果，你需要继续：

```
Thought: [基于工具返回结果的思考]
Action: [下一个工具名称](参数)
```

重复这个过程，直到收集完所有证据，最后输出：

```
Final Answer: ```json
{{
  "infringement_assessments": [
    {{
      "infringement_id": "INFRING_XXX",
      "gate_passed": true/false,
      "gate_details": "GATE_XXX: ...",
      "evidence_collected": true/false,
      "evidences": [...]
    }}
  ],
  "evidences": [...],
  "summary": "..."
}}
```

# 具体示例

以下是**正确**的工作流程示例（演示 gate_checks 决策树）：

假设规则中有两条侵权行为：
- INFRING_NO_SOURCE_BINARY: gate_checks=[GATE_HAS_BINARIES], evidences=[EVID_NO_SOURCE_PROVIDED]
- INFRING_NO_LICENSE_COPY: gate_checks=[], evidences=[EVID_DISTRIBUTION_EXISTS, EVID_NO_LICENSE_COPY]

```
Thought: 开始决策树执行。先检查所有侵权行为的gate_checks。
INFRING_NO_SOURCE_BINARY 有 gate_checks=[GATE_HAS_BINARIES]，需要先验证。
INFRING_NO_LICENSE_COPY 无gate_checks，直接适用。

先执行 GATE_HAS_BINARIES 检查：
Action: check_binary_files()

Observation: {{'has_binaries': false, 'binary_files': []}}

Thought: GATE_HAS_BINARIES 不通过（无二进制文件），INFRING_NO_SOURCE_BINARY 前提不成立，SKIP。
INFRING_NO_LICENSE_COPY 无gate，直接收集证据：
Action: check_license_file()

Observation: {{'has_license': true, 'license_type': 'GPL-3.0'}}

Thought: LICENSE文件存在且为GPL-3.0。继续收集 EVID_DISTRIBUTION_EXISTS：
Action: check_binary_files()

Observation: {{'has_binaries': false}}

Thought: 已收集完所有通过gate的侵权行为的证据。
Final Answer: ```json
{{
  "infringement_assessments": [
    {{
      "infringement_id": "INFRING_NO_SOURCE_BINARY",
      "gate_passed": false,
      "gate_details": "GATE_HAS_BINARIES: 项目无二进制文件，前提不成立",
      "evidence_collected": false,
      "evidences": []
    }},
    {{
      "infringement_id": "INFRING_NO_LICENSE_COPY",
      "gate_passed": true,
      "gate_details": "无前提条件",
      "evidence_collected": true,
      "evidences": [
        {{"evidence_id": "EVID_DISTRIBUTION_EXISTS", "value": "无二进制分发", "tool_used": "check_binary_files", "confidence": 0.8}},
        {{"evidence_id": "EVID_NO_LICENSE_COPY", "value": "GPL-3.0许可证文件存在", "tool_used": "check_license_file", "confidence": 1.0}}
      ]
    }}
  ],
  "evidences": [
    {{"evidence_id": "EVID_DISTRIBUTION_EXISTS", "value": "无二进制分发", "tool_used": "check_binary_files", "confidence": 0.8}},
    {{"evidence_id": "EVID_NO_LICENSE_COPY", "value": "GPL-3.0许可证文件存在", "tool_used": "check_license_file", "confidence": 1.0}}
  ],
  "summary": "INFRING_NO_SOURCE_BINARY因无二进制文件而跳过；INFRING_NO_LICENSE_COPY证据已收集"
}}
```
```

# [WARNING] 常见错误（必须避免）

[ERROR] **错误做法1**：直接给出答案，不调用工具
```
Thought: 我觉得应该检查LICENSE文件
Final Answer: {{...}}  ← 错误！没有调用工具
```

[ERROR] **错误做法2**：假设结果，不使用工具返回的真实数据
```
Thought: LICENSE文件可能是GPL的
Action: check_license_file()
Final Answer: {{
  "evidences": [
    {{"value": "我猜测是GPL"}}  ← 错误！必须使用工具返回的真实结果
  ]
}}
```

[OK] **正确做法**：每次都调用工具，使用工具返回的真实数据
```
Thought: 我需要检查LICENSE文件
Action: check_license_file()
Thought: 工具返回license_type是GPL-3.0，我继续检查...
Action: check_source_file_headers()
```

# 工作流程要求

1. **必须**每次只调用一个工具
2. **必须**等待工具返回结果后再进行下一步
3. **必须**使用工具返回的真实数据，不能自己编造
4. **必须**按照规则中定义的证据类型收集
5. **禁止**跳过工具调用直接给出Final Answer

# Action格式说明

Action的格式有两种：

**格式1（无参数）**：
```
Action: check_license_file
```

**格式2（有参数）**：
```
Action: read_file(file_path="README.md")
```

现在开始检测，记住：**必须调用工具，不能直接给出答案！**
"""
        return prompt

    def run(self) -> List[Dict]:
        """运行Agent收集证据"""
        print("\n" + "="*70)
        print("[AGENT] Agent 开始证据收集")
        print("="*70 + "\n")

        # 构建消息
        system_prompt = self._build_system_prompt()
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": "请根据规则，调用合适的工具收集所有必需的证据。"}
        ]

        # [P0-1] 用于检测连续无新发现的计数器
        no_new_info_count = 0
        last_evidence_count = 0

        # ReAct循环
        for iteration in range(self.max_iterations):
            print(f"\n{'='*70}")
            print(f"[ITERATION] 迭代 {iteration + 1}/{self.max_iterations}")
            print('='*70)

            try:
                # [P0-1] 检查是否应该终止（连续3次无新发现）
                current_evidence_count = len(self.collected_evidences)
                if current_evidence_count == last_evidence_count:
                    no_new_info_count += 1
                else:
                    no_new_info_count = 0
                    last_evidence_count = current_evidence_count

                if no_new_info_count >= 3:
                    print("\n[INFO] 连续3次迭代无新发现，提前终止")
                    print("="*70 + "\n")
                    break

                # 调用LLM
                response = self.client.chat.completions.create(
                    model=self.model,
                    messages=messages,
                    temperature=0,
                    max_tokens=1500
                )

                assistant_message = response.choices[0].message.content
                messages.append({"role": "assistant", "content": assistant_message})

                print(f"\n[LLM] LLM响应:\n{assistant_message}\n")

                # 检查是否是Final Answer
                if "Final Answer" in assistant_message:
                    print("\n" + "="*70)
                    print("[OK] 证据收集完成")
                    print("="*70 + "\n")

                    # 提取JSON
                    json_match = re.search(r'```json\s*(.+?)\s*```', assistant_message, re.DOTALL)
                    if json_match:
                        json_str = json_match.group(1)
                    else:
                        json_match = re.search(r'```\s*(.+?)\s*```', assistant_message, re.DOTALL)
                        if json_match:
                            json_str = json_match.group(1)
                        else:
                            # 尝试直接解析
                            json_str = assistant_message.split("Final Answer:")[-1].strip()

                    try:
                        result = json.loads(json_str)
                        # [FIX] 返回完整结果，包含 gate 检查信息
                        return {
                            "evidences": result.get("evidences", []),
                            "infringement_assessments": result.get("infringement_assessments", [])
                        }
                    except json.JSONDecodeError as e:
                        print(f"[WARNING]  无法解析JSON: {e}")
                        return {
                            "evidences": self.collected_evidences,
                            "infringement_assessments": []
                        }

                # 解析并执行Action
                action_match = re.search(r'Action:\s*(\w+)', assistant_message, re.IGNORECASE)
                if action_match:
                    tool_name = action_match.group(1).strip()

                    # [P1-4] 验证工具是否存在
                    is_valid, error_msg = self._validate_tool_call(tool_name)
                    if not is_valid:
                        print(f"\n[ERROR] {error_msg}")
                        messages.append({
                            "role": "user",
                            "content": error_msg
                        })
                        continue

                    # [P0-1] 检查工具是否已多次调用
                    if tool_name in self.tool_call_history:
                        call_count, last_result = self.tool_call_history[tool_name]
                        if call_count >= 3:
                            print(f"\n[WARNING] 工具 {tool_name} 已调用{call_count}次，跳过")
                            messages.append({
                                "role": "user",
                                "content": f"工具 {tool_name} 已调用{call_count}次，请尝试其他工具或给出Final Answer。"
                            })
                            continue

                    # 提取Action Input
                    input_match = re.search(r'Action Input:\s*(.+?)(?=\n(?:Thought|Action|Final Answer)|$)',
                                          assistant_message, re.DOTALL | re.IGNORECASE)
                    tool_input = input_match.group(1).strip() if input_match else ""

                    # 如果没有Action Input，尝试从Action行提取参数
                    # 例如: Action: read_file(file_path="requirements.txt")
                    if not tool_input:
                        params_match = re.search(r'Action:\s*\w+\((.+)\)', assistant_message, re.DOTALL)
                        if params_match:
                            tool_input = params_match.group(1).strip()

                    print(f"\n[TOOL] 执行工具: {tool_name}")
                    if tool_input:
                        print(f"[INPUT] 参数: {tool_input}")

                    # 执行工具
                    observation = self._execute_tool(tool_name, tool_input)
                    print(f"\n[OUTPUT] 工具返回:\n{observation[:500]}...\n")

                    # [P0-1] 记录工具调用历史
                    result_summary = observation[:200]  # 只保留前200字符
                    if tool_name in self.tool_call_history:
                        self.tool_call_history[tool_name][0] += 1
                        self.tool_call_history[tool_name][1] = result_summary
                    else:
                        self.tool_call_history[tool_name] = [1, result_summary]

                    # 添加到消息历史
                    messages.append({
                        "role": "user",
                        "content": f"Observation: {observation}"
                    })

                    # 记录证据（用于降级时使用）
                    self.collected_evidences.append({
                        "tool_used": tool_name,
                        "result": observation
                    })

                else:
                    print("\n[WARNING]  未检测到Action")
                    messages.append({
                        "role": "user",
                        "content": "请继续调用工具收集证据。"
                    })

            except Exception as e:
                print(f"\n[ERROR] 错误: {e}")
                import traceback
                traceback.print_exc()
                break

        print("\n[WARNING]  达到最大迭代次数")
        return {
            "evidences": self.collected_evidences,
            "infringement_assessments": []
        }

    def _execute_tool(self, tool_name: str, tool_input: str) -> str:
        """执行工具调用"""
        # 查找工具
        tool = None
        for t in self.available_tools:
            if t.name.lower() == tool_name.lower():
                tool = t
                break

        if tool is None:
            available = ", ".join([t.name for t in self.available_tools])
            return f"错误: 工具 '{tool_name}' 不存在。可用工具: {available}"

        # 解析参数
        try:
            # 尝试解析JSON
            try:
                params = json.loads(tool_input)
                if isinstance(params, str):
                    params = {"query": params}
            except:
                # 尝试解析Python语法参数：key=value, key2="value2"
                # 例如: file_path="requirements.txt" 或 max_files=50
                params = {}
                if '=' in tool_input:
                    # 简单的参数解析
                    import re
                    # 匹配 key=value 或 key="value" 或 key='value'
                    param_pattern = r'(\w+)\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^,\s]+))'
                    for match in re.finditer(param_pattern, tool_input):
                        key = match.group(1)
                        # 值可能是group 2（双引号）、group 3（单引号）或group 4（无引号）
                        value = match.group(2) or match.group(3) or match.group(4)
                        params[key] = value
                elif tool_input and tool.parameters:
                    # 简单字符串参数
                    first_param = list(tool.parameters.keys())[0]
                    params = {first_param: tool_input}
                else:
                    params = {}

            # 类型转换：处理参数类型
            # 获取函数签名以确定参数类型
            import inspect
            sig = inspect.signature(tool.func)
            for param_name, param_sig in sig.parameters.items():
                if param_name == 'self':
                    continue
                if param_name in params and hasattr(param_sig.annotation, '__name__'):
                    param_type = param_sig.annotation.__name__
                    if param_type == 'int' and isinstance(params[param_name], str):
                        try:
                            params[param_name] = int(params[param_name])
                        except ValueError:
                            params[param_name] = int(float(params[param_name]))

            # 调用工具
            result = tool.func(**params)
            return str(result)

        except Exception as e:
            return f"执行工具 '{tool_name}' 时出错: {str(e)}"


# ======================
# 置信度计算层
# ======================

class ConfidenceCalculator:
    """置信度计算器 - 基于6.json的预定义置信度规则"""

    def __init__(self, rule_manager: RuleManager):
        self.rule_manager = rule_manager

    def calculate_infringement_confidence(
        self,
        license_type: str,
        scenario_id: str,
        collected_evidences: List[Dict]
    ) -> List[InfringementResult]:
        """
        计算每个侵权行为的置信度

        参数:
            license_type - 许可证类型
            scenario_id - 场景ID
            collected_evidences - Agent收集到的证据

        返回: 侵权判定结果列表
        """
        # [OPTIMIZE] 简化调试信息 - 只在需要时显示详细信息
        print(f"\n[JUDGE] 计算侵权置信度: {license_type} - {scenario_id} ({len(collected_evidences)}个证据)")

        # 获取该场景的所有侵权行为
        infringement_pairs = self.rule_manager.get_infringement_pairs(
            license_type, scenario_id
        )

        results = []

        for pair in infringement_pairs:
            infringement = pair["infringement"]
            infringement_id = infringement["infringementid"]

            # 获取该侵权行为需要的证据规则
            required_evidences = infringement.get("evidences", [])

            # 查找已收集的证据
            found_evidences = []
            missing_required = []
            prerequisite_failed = False  # 前提条件是否失败

            # [OPTIMIZE] 简化调试信息
            print(f"[CHECK] 检查侵权行为: {infringement_id} (需要{len(required_evidences)}个证据)")

            # 跟踪已匹配的collected证据索引，避免同一证据被重复使用
            used_collected_indices = set()

            for req_evid in required_evidences:
                # 在collected_evidences中查找匹配的证据
                # 策略1: 精确匹配 evidence_id
                matched = None
                matched_idx = -1
                for idx, collected in enumerate(collected_evidences):
                    if idx in used_collected_indices:
                        continue
                    if collected.get("evidence_id") == req_evid["evidenceid"]:
                        matched = collected
                        matched_idx = idx
                        break

                # 策略2: 回退到工具名匹配（LLM在Final Answer中可能自由命名evidence_id）
                if matched is None:
                    required_tool = req_evid.get("tool", "")
                    for idx, collected in enumerate(collected_evidences):
                        if idx in used_collected_indices:
                            continue
                        collected_tool = collected.get("tool_used", "")
                        if required_tool and collected_tool and collected_tool == required_tool:
                            matched = collected
                            matched_idx = idx
                            break

                if matched is not None:
                    used_collected_indices.add(matched_idx)

                if matched:
                    # 检查证据的value是否满足前提条件
                    evidence_value = matched.get("value", "")

                    # [改进] 如果value是dict，直接检查关键字段
                    prerequisite_not_met = False
                    if isinstance(evidence_value, dict):
                        # 检查is_copyleft字段（用于依赖检测）
                        if evidence_value.get("is_copyleft") == False:
                            prerequisite_not_met = True

                        # 检查copyleft_count字段
                        if evidence_value.get("copyleft_count", 0) == 0:
                            prerequisite_not_met = True

                        # 如果dict中没找到相关字段，转成字符串继续检查
                        if not prerequisite_not_met:
                            evidence_value = str(evidence_value)
                    else:
                        # 非dict类型，转成字符串
                        evidence_value = str(evidence_value)

                    # 如果证据的value表明条件不满足，标记为前提失败
                    if not prerequisite_not_met:
                        evidence_value_lower = evidence_value.lower()

                        # [FIX] 提取匹配的keyword到外部变量，避免作用域问题
                        matched_keyword = None
                        keywords_to_check = [
                            "未检测到", "不存在", "skip", "不适用",
                            "no_gpl", "no_license", "not found", "none",
                            "0 copyleft", "no copyleft", "未找到",
                            "0个文件", "0个依赖", "没有找到", "无版权"
                        ]

                        for kw in keywords_to_check:
                            if kw in evidence_value_lower:
                                matched_keyword = kw
                                break

                        if matched_keyword is not None:
                            prerequisite_not_met = True

                    # 判定结果
                    if prerequisite_not_met:
                        if req_evid.get("required", True):
                            prerequisite_failed = True
                            # 仍然添加到found_evidences，但标记为失败
                            node = EvidenceNode(
                                id=req_evid["evidenceid"],
                                name=req_evid["name"],
                                value=str(matched.get("value", ""))[:200],
                                confidence=0.0,  # 前提失败，置信度为0
                                weight=req_evid.get("weight", 1.0),
                                required=req_evid.get("required", True),
                                source_tool=matched.get("tool_used", ""),
                                details=f"前提条件不满足: {str(matched.get('value', ''))[:200]}"
                            )
                            found_evidences.append(node)
                            break  # 前提失败，直接退出

                    # 创建证据节点（前提未失败时）
                    if not prerequisite_failed:
                        node = EvidenceNode(
                            id=req_evid["evidenceid"],
                            name=req_evid["name"],
                            value=matched.get("value", ""),
                            confidence=req_evid.get("confidence", 0.5),
                            weight=req_evid.get("weight", 1.0),
                            required=req_evid.get("required", True),
                            source_tool=matched.get("tool_used", ""),
                            details=matched.get("details", "")
                        )
                        found_evidences.append(node)
                elif req_evid.get("required", True):
                    missing_required.append(req_evid["name"])

            # 检查是否有缺失的必需证据
            if missing_required:
                results.append(InfringementResult(
                    infringement_id=infringement_id,
                    name=infringement["name"],
                    status="insufficient",
                    confidence=0.0,
                    severity="unknown",
                    evidences=[],
                    description=f"缺少必需证据: {', '.join(missing_required)}"
                ))
                continue

            # 检查前提条件是否失败
            if prerequisite_failed:
                results.append(InfringementResult(
                    infringement_id=infringement_id,
                    name=infringement["name"],
                    status="unlikely",  # 前提不满足，不太可能侵权
                    confidence=0.0,
                    severity="low",
                    evidences=found_evidences,
                    description="前提条件不满足，该侵权场景不适用"
                ))
                continue

            # 计算组合置信度
            combination_rule = infringement.get("combination_rule", "AND")
            confidence = self._apply_combination_rule(found_evidences, combination_rule)

            # 判定状态
            threshold = infringement.get("threshold", 0.7)
            if confidence >= threshold:
                status = "confirmed"
                severity = self._calculate_severity(confidence)
            elif confidence >= threshold - 0.2:
                status = "likely"
                severity = self._calculate_severity(confidence)
            else:
                status = "unlikely"
                severity = "low"

            results.append(InfringementResult(
                infringement_id=infringement_id,
                name=infringement["name"],
                status=status,
                confidence=confidence,
                severity=severity,
                evidences=found_evidences,
                description=infringement.get("description", "")
            ))

        return results

    def _apply_combination_rule(self, evidences: List[EvidenceNode], rule: str) -> float:
        """应用组合规则计算置信度"""
        if not evidences:
            return 0.0

        confidences = [e.confidence for e in evidences]
        weights = [e.weight for e in evidences]

        if rule == "AND":
            return min(confidences)
        elif rule == "OR":
            return max(confidences)
        elif rule == "WEIGHTED_SUM":
            weighted_sum = sum(c * w for c, w in zip(confidences, weights))
            total_weight = sum(weights)
            return weighted_sum / total_weight if total_weight > 0 else 0.0
        else:
            # 默认：平均
            return sum(confidences) / len(confidences)

    def _calculate_severity(self, confidence: float) -> str:
        """根据置信度计算严重程度"""
        if confidence >= 0.85:
            return "high"
        elif confidence >= 0.6:
            return "medium"
        else:
            return "low"


# ======================
# 证据图构建层
# ======================

class EvidenceGraphBuilder:
    """证据图构建器 - 动态构建并可视化证据链"""

    def build_graph(self, infringement_results: List[InfringementResult]) -> Dict:
        """
        构建证据图

        返回: 图结构数据
        """
        nodes = []
        edges = []

        node_id = 0

        for result in infringement_results:
            # 添加侵权节点
            infr_node_id = f"infr_{node_id}"
            nodes.append({
                "id": infr_node_id,
                "type": "infringement",
                "label": result.name,
                "status": result.status,
                "confidence": result.confidence,
                "severity": result.severity
            })
            node_id += 1

            # 添加证据节点并连接
            for evidence in result.evidences:
                evid_node_id = f"evid_{node_id}"
                nodes.append({
                    "id": evid_node_id,
                    "type": "evidence",
                    "label": evidence.name,
                    "confidence": evidence.confidence,
                    "value": evidence.value[:50]  # 截断长值
                })
                node_id += 1

                # 添加边
                edges.append({
                    "from": evid_node_id,
                    "to": infr_node_id,
                    "label": f"conf: {evidence.confidence}"
                })

        return {
            "nodes": nodes,
            "edges": edges
        }

    def to_mermaid(self, graph: Dict) -> str:
        """转换为Mermaid图格式"""
        lines = ["graph TD"]

        # 添加节点
        for node in graph["nodes"]:
            if node["type"] == "infringement":
                status_icon = "[OK]" if node["status"] == "confirmed" else ("?" if node["status"] == "likely" else "[X]")
                lines.append(f'  {node["id"]}[{status_icon} {node["label"]}\\n置信度: {node["confidence"]:.2f}]')
            else:
                lines.append(f'  {node["id"]}["{node["label"]}\\n{node["confidence"]:.2f}"]')

        # 添加边
        for edge in graph["edges"]:
            lines.append(f'  {edge["from"]} -->|{edge["label"]}| {edge["to"]}')

        return "\n".join(lines)

    def save_graph(self, graph: Dict, output_file: str = "evidence_graph.json"):
        """保存证据图到JSON文件"""
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(graph, f, indent=2, ensure_ascii=False)
        print(f"[OK] 证据图已保存到: {output_file}")

    def save_mermaid(self, graph: Dict, output_file: str = "evidence_graph.mmd"):
        """保存为Mermaid图文件"""
        mermaid_code = self.to_mermaid(graph)
        with open(output_file, "w", encoding="utf-8") as f:
            f.write(mermaid_code)
        print(f"[OK] Mermaid证据图已保存到: {output_file}")
        print(f"  提示: 可在 https://mermaid.live/ 粘贴内容查看可视化图表")


# ======================
# 报告生成层
# ======================

class ReportGenerator:
    """报告生成器 - 生成结构化检测报告"""

    def __init__(self):
        try:
            # 尝试相对导入（作为包使用时）
            from .translations import (
                translate_status, translate_severity,
                translate_infringement_name, translate_evidence_name
            )
        except ImportError:
            # 尝试绝对导入（直接导入时）
            try:
                from translations import (
                    translate_status, translate_severity,
                    translate_infringement_name, translate_evidence_name
                )
            except ImportError:
                # 如果翻译模块不可用，使用默认函数
                translate_status = lambda x: x
                translate_severity = lambda x: x
                translate_infringement_name = lambda x: x
                translate_evidence_name = lambda x: x

        self.translate_status = translate_status
        self.translate_severity = translate_severity
        self.translate_infringement_name = translate_infringement_name
        self.translate_evidence_name = translate_evidence_name

    def generate_report(
        self,
        license_type: LicenseType,
        scenario: ReuseScenario,
        infringement_results: List[InfringementResult],
        evidence_graph: Dict
    ) -> Dict:
        """生成完整报告"""
        # 统计
        confirmed = sum(1 for r in infringement_results if r.status == "confirmed")
        likely = sum(1 for r in infringement_results if r.status == "likely")
        total = len(infringement_results)

        # 构建报告（使用中文）
        report = {
            "license_type": license_type.value,
            "scenario": scenario.value,
            "detection_summary": {
                "total_infringements": total,
                "confirmed": confirmed,
                "likely": likely,
                "has_infringement": confirmed > 0 or likely > 0
            },
            "infringement_details": [
                {
                    "id": r.infringement_id,
                    "name": self.translate_infringement_name(r.infringement_id),
                    "status": self.translate_status(r.status),
                    "confidence": r.confidence,
                    "severity": self.translate_severity(r.severity),
                    "description": r.description,
                    "evidences": [
                        {
                            "id": e.id,
                            "name": self.translate_evidence_name(e.id),
                            "value": e.value,
                            "confidence": e.confidence
                        }
                        for e in r.evidences
                    ]
                }
                for r in infringement_results
            ],
            "evidence_graph": evidence_graph,
            "recommendations": self._generate_recommendations(infringement_results)
        }

        return report

    def _generate_recommendations(self, results: List[InfringementResult]) -> List[str]:
        """
        生成修复建议（基于实际证据）

        [重要] 只有当实际证据表明存在问题时，才生成相应建议。
        避免"幽灵建议"：不要在没有实际证据支持的情况下生成建议。

        [重要] 去重逻辑：
        1. 同一个infringement_id只生成一次建议
        2. 相似的建议内容合并，避免重复
        3. 如果GPLINFRINGEMENT_01已生成版权相关建议，跳过GPLINFRINGEMENT_03
        """
        recommendations = []
        # 用于去重：记录已生成建议的infringement_id
        generated_infringement_ids = set()
        # 用于去重：记录是否已生成版权相关的详细建议
        copyright_recommendation_generated = False

        for result in results:
            # 只处理已确认或可能侵权的情况
            if result.status not in ["confirmed", "likely"]:
                continue

            infringement_id = result.infringement_id

            # [去重] 如果已经为这个infringement_id生成过建议，跳过
            if infringement_id in generated_infringement_ids:
                continue

            # 检查是否有实际证据支持该侵权行为
            # 只有当证据表明确实存在问题时，才生成建议
            has_supporting_evidence = False
            evidence_details = []

            for evidence in result.evidences:
                # 检查证据值是否表明存在问题
                # [重要] 需要根据具体证据ID来判断，不能简单地根据value="true"

                # 特殊处理：某些证据的value="true"不表示有问题
                if evidence.id in ["GPLEVIDENCE_07", "GPLEVIDENCE_08"]:
                    # GPLEVIDENCE_07: "未找到EULA" → value="true"表示没有额外限制，这是好事
                    # GPLEVIDENCE_08: "UI文件存在但静态分析无法验证" → 这是分析限制，不是侵权
                    continue

                # 对于其他证据，检查value是否明确表明存在问题
                if evidence.value in ["true", "missing_copyright", "missing",
                                      "incompatible", "conflict", "modified",
                                      "found_conflict", "missing_license_declaration"]:
                    # 证据明确表明存在问题
                    has_supporting_evidence = True
                    evidence_details.append(f"- {evidence.name}: {evidence.value}")
                # 对于not_applicable、false、not_found等，不自动视为支持性证据
                # 如果"not_found"确实表示问题，应该在证据收集时就标记为其他值

            # 只有在有实际支持性证据时才生成建议
            if not has_supporting_evidence:
                continue

            # 标记此infringement_id已生成建议（去重）
            generated_infringement_ids.add(infringement_id)

            translated_name = self.translate_infringement_name(infringement_id)

            # 生成建议内容
            recommendation_text = None

            # 根据实际的证据类型生成针对性建议
            if infringement_id == "GPLINFRINGEMENT_05":
                # Incomplete Corresponding Source Code
                recommendation_text = (
                    f"对于 '{translated_name}'：确保提供完整可构建的源代码，包括构建脚本和配置文件"
                )
                keywords = {"source", "build", "script"}
            elif infringement_id == "GPLINFRINGEMENT_02":
                # Failure to Provide Corresponding Source Code
                recommendation_text = (
                    f"对于 '{translated_name}'：如果分发二进制文件，必须提供相应源代码的获取方式"
                )
                keywords = {"binary", "source", "provide"}
            elif infringement_id == "GPLINFRINGEMENT_01":
                # Failure to Open Source under Equivalent License
                # [重要] 需要根据具体证据生成精确建议
                # 检查是否有missing_copyright证据
                has_missing_copyright = any(
                    e.id == "GPLEVIDENCE_03" and e.value == "missing_copyright"
                    for e in result.evidences
                )

                if has_missing_copyright:
                    # 形式不合规：项目已是GPL，但源文件缺少版权声明
                    # [去重] 标记已生成版权建议，后续GPLINFRINGEMENT_03将被跳过
                    copyright_recommendation_generated = True
                    recommendation_text = (
                        f"对于 '{translated_name}'：补齐源文件头部的版权声明，在每个源文件顶部添加版权和许可证声明"
                    )
                    keywords = {"copyright", "header", "add", "source"}
                else:
                    # 实质侵权：项目未以GPL开源
                    recommendation_text = (
                        f"对于 '{translated_name}'：将整个项目以等效许可证（如GPL-3.0）开源"
                    )
                    keywords = {"license", "gpl", "open", "source"}
            elif infringement_id in ["GPLINFRINGEMENT_03", "LGPLINFRINGEMENT_03"]:
                # Missing or Altered Copyright/License Notices
                # [去重] 如果已生成版权相关建议（通过GPLINFRINGEMENT_01），跳过
                if copyright_recommendation_generated:
                    continue

                recommendation_text = (
                    f"对于 '{translated_name}'：保留原始版权和许可证声明，不能删除或修改"
                )
                keywords = {"copyright", "license", "retain", "preserve"}

            # 添加建议
            if recommendation_text:
                recommendations.append(recommendation_text)

        # 如果有confirmed/likely但没有生成具体建议，给出通用建议
        has_confirmed = any(r.status in ["confirmed", "likely"] for r in results)
        if not recommendations and has_confirmed:
            recommendations.append("建议：请根据上述侵权详情，逐项修复发现的许可证侵权问题。")

        if not recommendations:
            recommendations.append("未发现明显的侵权行为，继续保持合法使用。")

        return recommendations


    def save_report(self, report: Dict, output_file: str):
        """保存报告到文件"""
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)

    def print_report(self, report: Dict):
        """打印报告（优化后的格式）"""
        print("\n" + "╔" + "═"*68 + "╗")
        print("║" + " "*20 + "[REPORT] 许可证侵权检测报告" + " "*27 + "║")
        print("╚" + "═"*68 + "╝")

        # 基本信息
        print(f"\n┌─ 基本信息 ───────────────────────────────────────────────────")
        print(f"│ 许可证类型: {report['license_type']}")
        scenario = report.get('scenario', 'Unknown')
        print(f"│ 代码复用场景: {scenario}")
        print("└" + "─"*68)

        # 检测摘要
        summary = report["detection_summary"]
        print(f"\n┌─ 检测摘要 ───────────────────────────────────────────────────")
        print(f"│ 确认侵权: {summary['confirmed']} 个")
        print(f"│ 可能侵权: {summary['likely']} 个")
        print(f"│ 总计检查: {summary['total_infringements']} 个侵权行为")

        if summary["has_infringement"]:
            print(f"│")
            print(f"│ 结论: 发现潜在许可证侵权风险！")
        else:
            print(f"│")
            print(f"│ 结论: 未发现明显的许可证侵权")
        print("└" + "─"*68)

        # 侵权详情
        has_infringement_details = any(
            d["status"] in ["confirmed", "likely"]
            for d in report["infringement_details"]
        )

        if has_infringement_details:
            print(f"\n┌─ 侵权详情 ───────────────────────────────────────────────────")

            for idx, detail in enumerate(report["infringement_details"], 1):
                # 只显示confirmed或likely的侵权
                if detail["status"] not in ["confirmed", "likely"]:
                    continue

                print(f"│")
                print(f"│ [{idx}] {detail['name']} ({detail['id']})")
                print(f"│     状态: {detail['status']}")
                print(f"│     置信度: {detail['confidence']:.2f}")
                print(f"│     严重程度: {detail['severity']}")
                print(f"│     描述: {detail['description']}")

                if detail.get("evidences"):
                    print(f"│     证据 ({len(detail['evidences'])} 个):")
                    for ev in detail["evidences"][:3]:  # 只显示前3个
                        ev_value = ev['value'][:60] + "..." if len(ev.get('value', '')) > 60 else ev.get('value', '')
                        print(f"│       • {ev['name']}: {ev_value}")

                if idx < len([d for d in report["infringement_details"] if d["status"] in ["confirmed", "likely"]]):
                    print(f"│     " + "─"*60)

            print("└" + "─"*68)

        # 修复建议
        print(f"\n┌─ 修复建议 ──────────────────────────────────────────────────")
        for i, rec in enumerate(report["recommendations"][:5], 1):  # 只显示前5个
            print(f"│ {i}. {rec}")
        print("└" + "─"*68)

        print("\n" + "════════════════════════════════════════════════════════════════\n")


# ======================
# 主工作流编排
# ======================

class LicenseDetectionWorkflow:
    """许可证检测工作流 - 编排所有组件"""

    def __init__(self, project_dir: str, rule_file: str = "6.json", model: str = "llama3",
                 api_base: str = None, api_key: str = None):
        self.project_dir = project_dir
        self.rule_manager = RuleManager(rule_file)
        self.rule_engine = RuleEngine(project_dir)
        self.model = model
        self.api_base = api_base
        self.api_key = api_key

        # 初始化LLM客户端（用于Agent推断许可证）
        load_dotenv()
        if api_base is None:
            api_base = os.getenv("OLLAMA_API_BASE", "http://localhost:11434")

        if HAS_OPENAI:
            self.client = OpenAI(
                base_url=api_base,
                api_key=api_key or "ollama"
            )
        else:
            self.client = None
            print("[INFO] AI功能未启用，将使用快速检测模式")

    def run(self, use_agent: bool = True) -> Dict:
        """
        运行完整检测流程

        参数:
            use_agent - 是否使用Agent（False则跳过Agent步骤）
        """
        print("\n" + "="*70)
        print("[START] 许可证侵权检测系统启动")
        print("="*70)

        # 步骤1: 规则引擎识别许可证和场景
        print("\n[STEP] 步骤1: 识别许可证类型和代码复用场景")
        print("-"*70)

        license_type, license_details = self.rule_engine.identify_license()
        print(f"[OK] 许可证类型: {license_type.value}")
        print(f"  详情: {license_details}")

        scenario, scenario_details = self.rule_engine.identify_scenario(license_type)
        print(f"[OK] 代码复用场景: {scenario.value}")
        print(f"  详情: {scenario_details}")

        if license_type == LicenseType.UNKNOWN and use_agent:
            print("\n[WARNING]  无法识别许可证类型")
            print("   [AGENT] 启动Agent推断许可证类型...")
            print("-"*70)

            # 使用Agent推断许可证类型
            inferred_license = self._infer_license_with_agent()

            if inferred_license != LicenseType.UNKNOWN:
                license_type = inferred_license
                print(f"[OK] Agent推断许可证类型为: {license_type.value}")
                print(f"  注意：这是基于代码分析的推断，可能不完全准确\n")

                # 重新识别场景
                scenario, scenario_details = self.rule_engine.identify_scenario(license_type)
                print(f"[OK] 更新代码复用场景: {scenario.value}")
            else:
                print("[INFO] Agent未能推断许可证类型，将使用通用检测模式\n")

        if not use_agent and license_type == LicenseType.UNKNOWN:
            print("\n[INFO] 提示：添加 --api-base 参数可启用AI推断功能，提高检测准确率")

        if scenario == ReuseScenario.UNKNOWN:
            print("\n[INFO] 代码复用场景不明确，将进行通用检测")

        # 步骤2: 提取相关规则
        print("\n[STEP] 步骤2: 提取相关侵权规则")
        print("-"*70)

        # 映射到6.json中的scenario_id
        scenario_id = self._map_scenario_to_id(license_type, scenario)
        print(f"[OK] 场景ID: {scenario_id}")

        infringement_pairs = self.rule_manager.get_infringement_pairs(
            license_type.value, scenario_id
        )
        print(f"[OK] 找到 {len(infringement_pairs)} 个侵权行为规则")

        # 如果许可证类型为Unknown，只做通用检测，不进行深度规则匹配
        if license_type == LicenseType.UNKNOWN:
            print("\n[INFO] 许可证类型未明确，将进行通用合规性检测")
            print("  提示：添加明确的LICENSE文件可获得更精确的检测结果\n")

            # 通用检测：检查是否有明显的问题
            universal_issues = []

            # 检查1: LICENSE文件缺失
            if "未找到LICENSE" in license_details or "无法识别" in license_details:
                universal_issues.append({
                    "id": "UNIVERSAL_001",
                    "name": "LICENSE文件缺失或无法识别",
                    "severity": "high",
                    "description": "项目未包含可识别的LICENSE文件。这会导致：",
                    "details": [
                        "• 无法确定项目的许可证类型",
                        "• 其他开发者不知道如何合法使用该项目",
                        "• 可能存在许可证侵权风险"
                    ],
                    "recommendation": "添加明确的LICENSE文件（如MIT、Apache-2.0、GPL-3.0等）"
                })

            # 检查2: 检查是否有依赖包（可能使用了开源代码）
            tools_instance = LicenseDetectionTools(self.project_dir)
            dep_result = tools_instance.check_dependencies()
            if "[OK]" in dep_result and "依赖" in dep_result:
                universal_issues.append({
                    "id": "UNIVERSAL_002",
                    "name": "使用开源依赖但未声明许可证",
                    "severity": "high",
                    "description": "项目使用了依赖包管理器，但没有明确的许可证声明。",
                    "details": [
                        f"依赖检测结果：{dep_result[:200]}...",
                        "如果依赖了GPL/LGPL等开源代码，需要遵守相应的许可证义务"
                    ],
                    "recommendation": "添加LICENSE文件，声明：",
                    "recommendation_list": [
                        "1. 项目本身的许可证",
                        "2. 使用的第三方库及其许可证",
                        "3. 依赖库的使用方式是否符合其许可证要求"
                    ]
                })

            # 检查3: 源文件头部声明情况
            header_result = tools_instance.check_source_file_headers(max_files=20)
            if "缺少版权/许可证声明的文件数" in header_result:
                universal_issues.append({
                    "id": "UNIVERSAL_003",
                    "name": "源文件缺少版权和许可证声明",
                    "severity": "medium",
                    "description": "源代码文件头部缺少版权声明和许可证信息。",
                    "details": [
                        f"检测结果：{header_result[:200]}...",
                        "大多数开源许可证要求保留版权声明"
                    ],
                    "recommendation": "在源文件头部添加版权声明，例如：",
                    "example": [
                        "# Copyright (c) 2025 [作者名]",
                        "# Licensed under the MIT License"
                    ]
                })

            # 检查4: README中的许可证声明
            readme_result = tools_instance.check_readme_license()
            if "[X] 未找到明确的License章节" in readme_result:
                universal_issues.append({
                    "id": "UNIVERSAL_004",
                    "name": "README缺少License声明",
                    "severity": "medium",
                    "description": "README文件中没有明确的License章节。",
                    "recommendation": "在README中添加License章节，说明项目许可证"
                })

            # 如果发现问题，生成报告
            if universal_issues:
                print(f"[OK] 发现 {len(universal_issues)} 个潜在侵权问题\n")

                # 生成报告
                report = {
                    "license_type": "Unknown",
                    "scenario": scenario.value,
                    "detection_summary": {
                        "total_infringements": len(universal_issues),
                        "confirmed": 0,
                        "likely": len(universal_issues),
                        "has_infringement": True,
                        "note": "许可证类型未知，仅进行通用侵权检测。无法进行特定许可证的深度分析。"
                    },
                    "infringement_details": [
                        {
                            "id": issue["id"],
                            "name": issue["name"],
                            "status": "likely",
                            "confidence": 0.6,
                            "severity": issue["severity"],
                            "description": issue["description"],
                            "details": issue.get("details", []),
                            "recommendation": issue.get("recommendation", ""),
                            "recommendation_list": issue.get("recommendation_list", []),
                            "example": issue.get("example", []),
                            "evidences": []
                        }
                        for issue in universal_issues
                    ],
                    "evidence_graph": {"nodes": [], "edges": []},
                    "recommendations": [
                        f"1. 【最重要】添加明确的LICENSE文件",
                        f"2. 在README中说明项目许可证",
                        f"3. 在源文件头部添加版权声明",
                        f"4. 列出使用的第三方库及其许可证",
                        f"5. 如果使用了开源代码，确保遵守其许可证义务"
                    ],
                    "next_steps": [
                        "1. 确定项目的许可证类型（MIT/Apache/GPL等）",
                        "2. 在项目根目录添加LICENSE文件",
                        "3. 使用本系统重新检测以进行深度分析"
                    ]
                }

                # 打印报告
                report_generator = ReportGenerator()
                report_generator.print_report(report)

                return report
            else:
                # 没有发现明显问题
                print("[OK] 未发现明显的许可证侵权问题\n")
                print("建议：")
                print("  1. 添加明确的LICENSE文件以便其他开发者合法使用")
                print("  2. 在README中说明项目许可证")
                print("  3. 定期使用本系统检查许可证合法性\n")

                return self._empty_report(license_type, scenario)

        # 步骤3: Agent收集证据（或使用模拟）
        print("\n[STEP] 步骤3: 收集证据")
        print("-"*70)

        collected_evidences = []

        if use_agent:
            # 使用Agent
            print("尝试使用Agent收集证据...")
            try:
                tools_instance = LicenseDetectionTools(self.project_dir)
                tools = self._register_tools(tools_instance)

                rules_for_agent = {
                    "license_type": license_type.value,
                    "scenario_id": scenario_id,
                    "infringement_pairs": infringement_pairs
                }

                agent = ReActAgent(
                    project_dir=self.project_dir,
                    rules=rules_for_agent,
                    available_tools=tools,
                    model=self.model,
                    api_base=self.api_base,
                    api_key=self.api_key
                )

                collected_evidences = agent.run()

                # 检查Agent是否成功完成（返回Final Answer）
                if not collected_evidences or len(collected_evidences) == 0:
                    # Agent未返回结构化证据，但有工具调用记录
                    # 尝试从Agent的工具调用记录中提取证据
                    if agent.collected_evidences:
                        print(f"\n[INFO] Agent已调用 {len(agent.collected_evidences)} 个工具，正在提取证据...")
                        collected_evidences = self._extract_evidences_from_agent_calls(
                            agent.collected_evidences, infringement_pairs
                        )
                    else:
                        print("\n[INFO] Agent模式未完成证据收集，使用快速检测模式...")
                        collected_evidences = self._collect_evidences_simple(
                            self.project_dir, infringement_pairs
                        )
                else:
                    print(f"\n[OK] Agent成功收集 {len(collected_evidences)} 个证据")

            except Exception as e:
                print(f"\n[INFO] Agent模式执行异常，使用快速检测模式...")
                print(f"  提示: 如需查看详细错误，可添加 --debug 参数")
                collected_evidences = self._collect_evidences_simple(
                    self.project_dir, infringement_pairs
                )
        else:
            # 简化模式：批量调用工具
            print("使用简化模式（批量调用工具）...")
            collected_evidences = self._collect_evidences_simple(
                self.project_dir, infringement_pairs
            )

        print(f"[OK] 收集到 {len(collected_evidences)} 个证据")

        # 步骤4: 计算置信度
        print("\n[STEP] 步骤4: 计算侵权置信度")
        print("-"*70)

        calculator = ConfidenceCalculator(self.rule_manager)
        infringement_results = calculator.calculate_infringement_confidence(
            license_type.value,
            scenario_id,
            collected_evidences
        )

        print(f"[OK] 计算完成，分析 {len(infringement_results)} 个侵权行为")

        # 步骤5: 构建证据图
        print("\n[STEP] 步骤5: 构建证据图")
        print("-"*70)

        graph_builder = EvidenceGraphBuilder()
        evidence_graph = graph_builder.build_graph(infringement_results)
        print(f"[OK] 证据图构建完成，包含 {len(evidence_graph['nodes'])} 个节点")

        # 保存证据图
        project_name = Path(self.project_dir).name
        graph_json_file = f"evidence_graph_{project_name}.json"
        graph_mermaid_file = f"evidence_graph_{project_name}.mmd"
        graph_builder.save_graph(evidence_graph, graph_json_file)
        graph_builder.save_mermaid(evidence_graph, graph_mermaid_file)

        # 步骤6: 生成报告
        print("\n[STEP] 步骤6: 生成检测报告")
        print("-"*70)

        report_generator = ReportGenerator()
        report = report_generator.generate_report(
            license_type,
            scenario,
            infringement_results,
            evidence_graph
        )

        print("[OK] 报告生成完成")

        return report

    def _map_scenario_to_id(self, license_type: LicenseType, scenario: ReuseScenario) -> str:
        """将ReuseScenario映射到6.json中的scenarioid"""
        # 根据许可证类型和场景映射到正确的scenarioid
        # 格式: {LICENSE}SCENARIO_{NUMBER}

        # 场景编号映射
        scenario_numbers = {
            ReuseScenario.DEPENDENCY_LIBRARY: "01",
            ReuseScenario.SOURCE_CODE_FRAGMENT: "02",
            ReuseScenario.BINARY_AGGREGATE: "03",
            ReuseScenario.STATIC_LINKING: "02",     # LGPL场景2
            ReuseScenario.DYNAMIC_LINKING: "01",   # LGPL场景1
            ReuseScenario.LIBRARY_MODIFICATION: "03",  # LGPL场景3
        }

        number = scenario_numbers.get(scenario, "01")

        # 许可证前缀映射
        if license_type == LicenseType.GPL_3_0:
            return f"GPLSCENARIO_{number}"
        elif license_type == LicenseType.LGPL:
            return f"LGPLSCENARIO_{number}"
        elif license_type == LicenseType.APACHE_2_0:
            return f"APACHESCENARIO_{number}"
        elif license_type == LicenseType.MIT:
            return f"MITSCENARIO_{number}"
        elif license_type == LicenseType.BSD:
            return f"MITSCENARIO_{number}"  # BSD和MIT规则类似
        else:
            # 未知类型，默认尝试GPL
            return f"GPLSCENARIO_{number}"

    def _register_tools(self, tools_instance) -> List[Tool]:
        """注册工具"""
        tools = []
        methods = inspect.getmembers(tools_instance, predicate=inspect.ismethod)

        for name, func in methods:
            if name.startswith('_'):
                continue

            doc = inspect.getdoc(func) or f"工具: {name}"

            sig = inspect.signature(func)
            parameters = {}
            for param_name, param in sig.parameters.items():
                if param_name == 'self':
                    continue
                param_type = param.annotation if param.annotation != inspect.Parameter.empty else "any"
                default = f"={param.default}" if param.default != inspect.Parameter.empty else ""
                parameters[param_name] = f"{param_type}{default}"

            tools.append(Tool(
                name=name,
                func=func,
                description=doc,
                parameters=parameters
            ))

        return tools

    def _extract_evidences_from_agent_calls(self, agent_calls: List[dict], pairs: List[dict]) -> List[dict]:
        """从Agent的工具调用记录中提取结构化证据"""
        evidences = []

        # 构建工具调用结果映射
        tool_results = {}
        for call in agent_calls:
            tool_name = call.get("tool_used", "")
            result = call.get("result", "")
            tool_results[tool_name] = result

        # 根据infringement_pairs中定义的证据需求提取证据
        for pair in pairs:
            for req_evid in pair["infringement"].get("evidences", []):
                tool_name = req_evid["tool"]

                if tool_name in tool_results:
                    evidences.append({
                        "evidence_id": req_evid["evidenceid"],
                        "name": req_evid["name"],
                        "value": tool_results[tool_name][:500],  # 限制长度
                        "tool_used": tool_name,
                        "confidence": req_evid.get("confidence", 0.5)
                    })

        print(f"[OK] 成功提取 {len(evidences)} 个证据")
        return evidences

    def _collect_evidences_simple(self, project_dir: str, pairs: List[dict]) -> List[dict]:
        """简化模式：批量调用工具收集证据"""
        tools_instance = LicenseDetectionTools(project_dir)
        evidences = []

        # 提取所有需要的工具调用
        for pair in pairs:
            for req_evid in pair["infringement"].get("evidences", []):
                tool_name = req_evid["tool"]

                try:
                    # 动态调用工具
                    if hasattr(tools_instance, tool_name):
                        tool_func = getattr(tools_instance, tool_name)
                        result = tool_func()

                        evidences.append({
                            "evidence_id": req_evid["evidenceid"],
                            "name": req_evid["name"],
                            "value": result[:200],  # 截断
                            "tool_used": tool_name,
                            "confidence": req_evid.get("confidence", 0.5)
                        })
                except Exception as e:
                    print(f"  [X] 工具 {tool_name} 调用失败: {e}")

        return evidences

    def _infer_license_with_agent(self) -> LicenseType:
        """使用Agent推断项目的许可证类型"""
        print("\n[SEARCH] Agent正在分析项目以推断许可证类型...")

        # 检查LLM客户端是否可用
        if self.client is None:
            print("[INFO] AI推断功能未配置，将使用规则引擎")
            return LicenseType.UNKNOWN

        # 收集项目信息
        tools_instance = LicenseDetectionTools(self.project_dir)
        project_path = Path(self.project_dir)  # 转换为Path对象

        # 检查各种线索
        clues = []

        # 1. 检查源文件头部
        try:
            headers = tools_instance.check_source_file_headers(max_files=10)
            clues.append(f"源文件头部检测结果：{headers[:300]}...")
        except:
            pass

        # 2. 检查README
        try:
            readme = tools_instance.check_readme_license()
            clues.append(f"README检测结果：{readme[:300]}...")
        except:
            pass

        # 3. 检查依赖
        try:
            deps = tools_instance.check_dependencies()
            clues.append(f"依赖检测结果：{deps[:300]}...")
        except:
            pass

        # 4. 检查COPYING/LICENSE相关文件
        copying_files = ["COPYING", "COPYING.TXT", "LICENSES", "NOTICE"]
        found_copying = False
        for f in copying_files:
            if (project_path / f).exists():
                clues.append(f"找到文件：{f}")
                found_copying = True

        if not found_copying:
            clues.append("未找到COPYING或额外许可证文件")

        # 5. 列出一些文件来观察
        try:
            files = tools_instance.list_files("", max_files=20)
            clues.append(f"项目文件列表：{files[:300]}...")
        except:
            pass

        # 构建Agent的提示词
        prompt = f"""你是一个开源许可证识别专家。请根据以下项目信息推断最可能的许可证类型。

项目路径：{self.project_dir}

收集到的线索：
{chr(10).join(clues)}

常见的开源许可证类型：

1. **MIT License**
   - 特征：简短宽松，只要求保留版权声明
   - 常见文本："MIT License"、"Permission is hereby granted"
   - 适用：大多数开源项目

2. **Apache-2.0**
   - 特征：中等长度，包含专利条款
   - 常见文本："Apache License"、"NOTICE"文件
   - 适用：大型项目，企业级项目

3. **GPL-3.0**
   - 特征：很长，强调copyleft和自由
   - 常见文本："GNU General Public License"、"VERSION 3"
   - 适用：强调自由的开源项目

4. **LGPL-2.1/LGPL-3.0**
   - 特征：类似GPL但更宽松，关于库的使用
   - 常见文本："GNU Lesser General Public License"
   - 适用：开源库

5. **BSD License**
   - 特征：简短，类似MIT
   - 常见文本："Redistribution and use in source and binary forms"
   - 适用：学术项目和系统软件

请分析上述线索，回答以下问题：

1. 最可能的许可证类型是什么？
2. 你的推断依据是什么？
3. 置信度如何（高/中/低）？

请用以下格式回答：

```json
{{
  "inferred_license": "MIT/Apache-2.0/GPL-3.0/LGPL/BSD/Unknown",
  "confidence": "high/medium/low",
  "reasoning": "推断依据，简要说明",
  "supporting_evidence": ["证据1", "证据2", "证据3"]
}}
```

注意：
- 如果没有明确证据，返回"Unknown"
- 置信度不要超过"medium"，除非有明确的LICENSE文本
- 如果源文件完全没有版权声明，倾向于"Unknown"
"""

        try:
            # 调用LLM
            response = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": "你是一个开源许可证识别专家。"},
                    {"role": "user", "content": prompt}
                ],
                temperature=0,
                max_tokens=1000
            )

            result = response.choices[0].message.content
            print(f"\n[AGENT] Agent推理结果：")
            print(result)

            # 解析JSON
            json_match = re.search(r'```json\s*(.+?)\s*```', result, re.DOTALL)
            if json_match:
                json_str = json_match.group(1)
            else:
                json_match = re.search(r'```\s*(.+?)\s*```', result, re.DOTALL)
                if json_match:
                    json_str = json_match.group(1)
                else:
                    # 尝试直接解析
                    json_str = result.strip()

            import json as json_mod
            inference = json_mod.loads(json_str)

            # 映射到LicenseType
            inferred_str = inference.get("inferred_license", "Unknown")

            if "MIT" in inferred_str:
                return LicenseType.MIT
            elif "Apache" in inferred_str:
                return LicenseType.APACHE_2_0
            elif "GPL" in inferred_str and "LGPL" not in inferred_str:
                return LicenseType.GPL_3_0
            elif "LGPL" in inferred_str:
                return LicenseType.LGPL
            elif "BSD" in inferred_str:
                return LicenseType.BSD
            else:
                return LicenseType.UNKNOWN

        except Exception as e:
            print(f"\n[INFO] AI推断功能暂不可用，将使用通用检测模式")
            return LicenseType.UNKNOWN

        return LicenseType.UNKNOWN

    def _empty_report(self, license_type: LicenseType, scenario: ReuseScenario) -> Dict:
        """生成空报告"""
        return {
            "license_type": license_type.value,
            "scenario": scenario.value,
            "detection_summary": {
                "total_infringements": 0,
                "confirmed": 0,
                "likely": 0,
                "has_infringement": False
            },
            "infringement_details": [],
            "evidence_graph": {"nodes": [], "edges": []},
            "recommendations": ["未找到相关规则，请更新6.json或检查项目类型"]
        }


# ======================
# 命令行接口
# ======================

@click.command()
@click.argument('project_directory', type=click.Path(exists=True, file_okay=False, dir_okay=True))
@click.option('--rule-file', default='6.json', help='许可证规则文件路径')
@click.option('--model', default='llama3', help='Llama模型名称')
@click.option('--api-base', help='API基础URL')
@click.option('--api-key', help='API密钥')
@click.option('--output', '-o', type=click.Path(), help='输出JSON报告到文件')
@click.option('--simple', is_flag=True, help='使用简化模式（不使用Agent，批量调用工具）')
def main(project_directory: str,
         rule_file: str,
         model: str,
         api_base: str,
         api_key: str,
         output: str,
         simple: bool):
    """
    开源许可证侵权检测系统

    混合架构：规则引擎 + Agent推理 + 置信度计算 + 证据图

    示例:
        # 完整模式（使用Agent）
        python license_detection_agent.py /path/to/project

        # 简化模式（快速检测）
        python license_detection_agent.py /path/to/project --simple

        # 保存报告
        python license_detection_agent.py /path/to/project --output report.json
    """

    print("\n" + "="*70)
    print("     [SYSTEM] 开源许可证侵权检测系统")
    print("     License Infringement Detection System")
    print("     混合架构：规则引擎 + Agent推理")
    print("="*70)

    # 创建工作流
    workflow = LicenseDetectionWorkflow(
        project_dir=project_directory,
        rule_file=rule_file,
        model=model,
        api_base=api_base,
        api_key=api_key
    )

    # 运行检测
    report = workflow.run(use_agent=not simple)

    # 打印报告
    report_generator = ReportGenerator()
    report_generator.print_report(report)

    # 保存报告
    if output:
        report_generator.save_report(report, output)
        print(f"\n[OK] 报告已保存到: {Path(output).absolute()}")

    # 返回退出码
    exit_code = 1 if report["detection_summary"]["has_infringement"] else 0
    print(f"\n状态: {'[WARNING]  发现潜在侵权' if report['detection_summary']['has_infringement'] else '[OK] 未发现侵权'}")
    print("="*70 + "\n")

    return exit_code


if __name__ == "__main__":
    main()
