"""
增强的许可证检测工具集 - 基于 ScanCode
Enhanced License Detection Tools - Powered by ScanCode Toolkit

架构设计：
- ScanCode-first: 优先使用 ScanCode 扫描结果（真实数据）
- Custom Fallback: ScanCode 不可用时回退到自定义工具
- P0 Priority: 实现最重要的三个检测工具

作者：demo_system
日期：2025
"""

import os
import re
import json
import requests
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass

try:
    from .scancode_wrapper import ScanCodeWrapper
except ImportError:
    from scancode_wrapper import ScanCodeWrapper

try:
    from .sourcerercc_wrapper import SourcererCCWrapper
except ImportError:
    try:
        from sourcerercc_wrapper import SourcererCCWrapper
    except ImportError:
        SourcererCCWrapper = None


@dataclass
class ToolResult:
    """工具返回结果"""
    success: bool
    data: Dict
    source: str  # "scancode" or "fallback"
    message: str = ""


# ======================
# P0 工具 1: check_license_file (增强版)
# ======================

class CheckLicenseFileTool:
    """
    LICENSE文件检测工具 - 增强版

    ScanCode优先策略：
    1. 如果 ScanCode 可用：使用 packages[0]['declared_license_expression_spdx']
    2. 如果 ScanCode 不可用：回退到读取 LICENSE 文件

    ScanCode 优势：
    - 准确识别 SPDX 标识符（如 "GPL-3.0-only", "MIT"）
    - 检测 score（置信度）
    - 自动识别多个 LICENSE 文件
    """

    def __init__(self, scancode_wrapper: Optional[ScanCodeWrapper] = None, project_dir: Optional[str] = None):
        """
        初始化工具

        Args:
            scancode_wrapper: ScanCode 封装实例（可选）
            project_dir: 项目目录（回退模式需要）
        """
        self.scancode = scancode_wrapper
        self.project_dir = Path(project_dir) if project_dir else None

    def check(self) -> ToolResult:
        """
        执行检测

        Returns:
            ToolResult {
                success: bool,
                data: {
                    "license_type": "GPL-3.0-only" | "MIT" | ...,
                    "license_file": "LICENSE",
                    "confidence": 0.95,
                    "source": "scancode" | "fallback",
                    "details": {...}
                }
            }
        """
        # 策略1: 优先使用 ScanCode
        if self.scancode and self.scancode.is_available():
            return self._check_with_scancode()

        # 策略2: 回退到自定义实现
        return self._check_fallback()

    def _check_with_scancode(self) -> ToolResult:
        """使用 ScanCode 检测"""
        try:
            # 获取项目许可证
            project_license = self.scancode.get_project_license()

            if not project_license:
                return ToolResult(
                    success=False,
                    data={},
                    source="scancode",
                    message="ScanCode 未检测到项目许可证声明"
                )

            # 获取统计信息
            stats = self.scancode.get_statistics()

            # 获取许可证冲突（如果有的话）
            mismatches = self.scancode.find_license_mismatches(min_score=80.0)

            return ToolResult(
                success=True,
                data={
                    "license_type": project_license,
                    "license_file": "detected_by_scancode",
                    "confidence": 1.0,  # ScanCode 检测置信度高
                    "source": "scancode",
                    "details": {
                        "total_files": stats.get("total_files", 0),
                        "files_with_licenses": stats.get("files_with_licenses", 0),
                        "license_distribution": stats.get("license_distribution", {}),
                        "license_mismatches": len(mismatches),
                        "mismatched_files": [m["path"] for m in mismatches[:5]]  # 只返回前5个
                    }
                },
                source="scancode",
                message=f"[OK] ScanCode 检测到许可证: {project_license}"
            )

        except Exception as e:
            # ScanCode 出错，回退到自定义实现
            print(f"[WARNING]  ScanCode 检测失败，回退到自定义实现: {e}")
            return self._check_fallback()

    def _check_fallback(self) -> ToolResult:
        """回退到自定义实现"""
        if not self.project_dir:
            return ToolResult(
                success=False,
                data={},
                source="fallback",
                message="回退模式需要 project_dir 参数"
            )

        license_files = ["LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING", "COPYING.txt"]
        found_license = None
        license_content = None

        for lic_file in license_files:
            lic_path = self.project_dir / lic_file
            if lic_path.exists():
                try:
                    license_content = lic_path.read_text(encoding="utf-8", errors="ignore")
                    found_license = lic_file
                    break
                except Exception as e:
                    continue

        if not found_license:
            return ToolResult(
                success=False,
                data={"license_type": "Unknown"},
                source="fallback",
                message="未找到 LICENSE 文件"
            )

        # 识别许可证类型
        license_type = self._identify_license(license_content)

        return ToolResult(
            success=True,
            data={
                "license_type": license_type,
                "license_file": found_license,
                "confidence": 0.8,  # 自定义实现置信度较低
                "source": "fallback",
                "details": {
                    "content_preview": license_content[:300] if license_content else ""
                }
            },
            source="fallback",
            message=f"[OK] 检测到许可证: {license_type} (来自 {found_license})"
        )

    def _identify_license(self, content: str) -> str:
        """识别许可证类型（回退实现）"""
        content_upper = content.upper()

        if "GNU GENERAL PUBLIC LICENSE" in content_upper:
            if "VERSION 3" in content_upper or "v3" in content_upper:
                return "GPL-3.0-only"
            return "GPL (version unclear)"
        elif "GNU LESSER GENERAL PUBLIC LICENSE" in content_upper:
            if "VERSION 3" in content_upper or "v3" in content_upper:
                return "LGPL-3.0-only"
            return "LGPL"
        elif "Apache License" in content:
            return "Apache-2.0"
        elif "MIT License" in content:
            return "MIT"
        else:
            return "Unknown"


# ======================
# P0 工具 2: check_source_file_headers (增强版)
# ======================

class CheckSourceFileHeadersTool:
    """
    源文件版权声明检测工具 - 增强版

    ScanCode优先策略：
    1. 如果 ScanCode 可用：使用 copyrights 字段
    2. 如果 ScanCode 不可用：回退到 grep 搜索

    ScanCode 优势：
    - 检测每个文件的版权声明（copyrights 字段）
    - 检测每个文件的持有人（holders 字段）
    - 检测许可证一致性
    - 可以推断代码来源（外部版权）
    """

    def __init__(self, scancode_wrapper: Optional[ScanCodeWrapper] = None, project_dir: Optional[str] = None):
        """
        初始化工具

        Args:
            scancode_wrapper: ScanCode 封装实例（可选）
            project_dir: 项目目录（回退模式需要）
        """
        self.scancode = scancode_wrapper
        self.project_dir = Path(project_dir) if project_dir else None

    def check(self, max_files: int = 100) -> ToolResult:
        """
        执行检测

        Args:
            max_files: 最大检查文件数

        Returns:
            ToolResult {
                success: bool,
                data: {
                    "total_files": 932,
                    "files_with_copyrights": 34,
                    "files_without_copyrights": 898,
                    "missing_ratio": 0.96,
                    "external_copyrights": {...},
                    "source": "scancode" | "fallback"
                }
            }
        """
        # 策略1: 优先使用 ScanCode
        if self.scancode and self.scancode.is_available():
            return self._check_with_scancode(max_files)

        # 策略2: 回退到自定义实现
        return self._check_fallback(max_files)

    def _check_with_scancode(self, max_files: int) -> ToolResult:
        """使用 ScanCode 检测"""
        try:
            # 获取统计信息
            stats = self.scancode.get_statistics()

            # 获取缺少版权声明的文件
            files_without = self.scancode.find_files_without_copyrights()

            # 获取外部版权声明（推断代码复用）
            external_copyrights = self.scancode.find_external_copyrights()

            # 计算比例
            total_files = stats.get("total_files", 0)
            files_with_copyrights = stats.get("files_with_copyrights", 0)
            missing_ratio = 1.0 - (files_with_copyrights / total_files) if total_files > 0 else 0.0

            # 查找许可证冲突（文件许可证与项目许可证不一致）
            mismatches = self.scancode.find_license_mismatches(min_score=80.0)

            return ToolResult(
                success=True,
                data={
                    "total_files": total_files,
                    "files_with_copyrights": files_with_copyrights,
                    "files_without_copyrights": len(files_without),
                    "missing_ratio": missing_ratio,
                    "external_copyrights": external_copyrights,
                    "license_mismatches": len(mismatches),
                    "mismatched_files": [
                        {
                            "path": m["path"],
                            "file_license": m["file_license"],
                            "project_license": m["project_license"],
                            "score": m["score"]
                        }
                        for m in mismatches[:10]  # 只返回前10个
                    ],
                    "source": "scancode"
                },
                source="scancode",
                message=f"[OK] ScanCode 检测完成: {files_with_copyrights}/{total_files} 文件有版权声明"
            )

        except Exception as e:
            print(f"[WARNING]  ScanCode 检测失败，回退到自定义实现: {e}")
            return self._check_fallback(max_files)

    def _check_fallback(self, max_files: int) -> ToolResult:
        """回退到自定义实现"""
        if not self.project_dir:
            return ToolResult(
                success=False,
                data={},
                source="fallback",
                message="回退模式需要 project_dir 参数"
            )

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

        missing_ratio = len(files_without_notice) / total_files if total_files > 0 else 0.0

        return ToolResult(
            success=True,
            data={
                "total_files": total_files,
                "files_with_copyrights": total_files - len(files_without_notice),
                "files_without_copyrights": len(files_without_notice),
                "missing_ratio": missing_ratio,
                "files_without_examples": files_without_notice[:10],  # 示例
                "source": "fallback"
            },
            source="fallback",
            message=f"[OK] 检测完成: {total_files - len(files_without_notice)}/{total_files} 文件有版权声明 (回退模式)"
        )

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


# ======================
# P0 工具 3: check_dependencies (增强版)
# ======================

class CheckDependenciesTool:
    """
    依赖包检测工具 - 增强版

    ScanCode优先策略：
    1. 如果 ScanCode 可用：使用 dependencies 字段
    2. 如果 ScanCode 不可用：回退到读取 requirements.txt/package.json
    3. 额外增强：调用 PyPI API 获取依赖包的真实许可证

    ScanCode 优势：
    - 自动检测依赖包（dependencies 字段）
    - 支持 pip、npm、maven 等多种包管理器
    - 检测依赖包的版本

    PyPI API 增强：
    - 获取依赖包的真实 LICENSE（解决 ScanCode 只有包名的问题）
    """

    def __init__(self, scancode_wrapper: Optional[ScanCodeWrapper] = None, project_dir: Optional[str] = None):
        """
        初始化工具

        Args:
            scancode_wrapper: ScanCode 封装实例（可选）
            project_dir: 项目目录（回退模式需要）
        """
        self.scancode = scancode_wrapper
        self.project_dir = Path(project_dir) if project_dir else None
        self.pypi_cache = {}  # PyPI API 缓存

    def check(self) -> ToolResult:
        """
        执行检测

        Returns:
            ToolResult {
                success: bool,
                data: {
                    "total_dependencies": 37,
                    "dependencies": [
                        {
                            "name": "requests",
                            "version": "2.28.0",
                            "license": "Apache-2.0",
                            "pypi_license": "Apache License 2.0",
                            "is_copyleft": false
                        },
                        ...
                    ],
                    "copyleft_deps": [...],
                    "source": "scancode" | "fallback"
                }
            }
        """
        # 策略1: 优先使用 ScanCode
        if self.scancode and self.scancode.is_available():
            return self._check_with_scancode()

        # 策略2: 回退到自定义实现
        return self._check_fallback()

    def _check_with_scancode(self) -> ToolResult:
        """使用 ScanCode 检测"""
        try:
            # 获取依赖包
            dependencies = self.scancode.get_dependencies()

            if not dependencies:
                return ToolResult(
                    success=False,
                    data={"total_dependencies": 0, "dependencies": []},
                    source="scancode",
                    message="ScanCode 未检测到依赖包"
                )

            # 增强：调用 PyPI API 获取真实 LICENSE
            enhanced_deps = []
            copyleft_deps = []

            for dep in dependencies[:50]:  # 限制最多50个，避免API调用过多
                dep_name = dep.get("name", "")
                dep_version = dep.get("version", "unknown")

                # 尝试从 PyPI 获取 LICENSE
                pypi_info = self._fetch_pypi_license(dep_name)

                enhanced_dep = {
                    "name": dep_name,
                    "version": dep_version,
                    "license": dep.get("license", "Unknown"),
                    "pypi_license": pypi_info.get("license", "Unknown"),
                    "is_copyleft": self._is_copyleft(pypi_info.get("license", "")),
                    "extracted_license_statement": dep.get("extracted_license_statement", "")
                }

                enhanced_deps.append(enhanced_dep)

                if enhanced_dep["is_copyleft"]:
                    copyleft_deps.append(enhanced_dep)

            return ToolResult(
                success=True,
                data={
                    "total_dependencies": len(enhanced_deps),
                    "dependencies": enhanced_deps,
                    "copyleft_deps": copyleft_deps,
                    "copyleft_count": len(copyleft_deps),
                    "source": "scancode"
                },
                source="scancode",
                message=f"[OK] ScanCode 检测到 {len(enhanced_deps)} 个依赖包，其中 {len(copyleft_deps)} 个是 copyleft"
            )

        except Exception as e:
            print(f"[WARNING]  ScanCode 检测失败，回退到自定义实现: {e}")
            return self._check_fallback()

    def _check_fallback(self) -> ToolResult:
        """回退到自定义实现"""
        if not self.project_dir:
            return ToolResult(
                success=False,
                data={},
                source="fallback",
                message="回退模式需要 project_dir 参数"
            )

        dependencies = []
        copyleft_deps = []

        # 检测 Python 依赖
        if (self.project_dir / "requirements.txt").exists():
            try:
                reqs = (self.project_dir / "requirements.txt").read_text(encoding="utf-8", errors="ignore")
                for line in reqs.split('\n'):
                    line = line.strip()
                    if not line or line.startswith('#'):
                        continue

                    # 解析包名和版本
                    pkg_name, pkg_version = self._parse_requirement(line)

                    # 尝试从 PyPI 获取 LICENSE
                    pypi_info = self._fetch_pypi_license(pkg_name)

                    dep = {
                        "name": pkg_name,
                        "version": pkg_version,
                        "license": "Unknown",
                        "pypi_license": pypi_info.get("license", "Unknown"),
                        "is_copyleft": self._is_copyleft(pypi_info.get("license", ""))
                    }

                    dependencies.append(dep)

                    if dep["is_copyleft"]:
                        copyleft_deps.append(dep)

            except Exception as e:
                pass

        # 检测 Node.js 依赖
        if (self.project_dir / "package.json").exists():
            try:
                pkg_content = (self.project_dir / "package.json").read_text(encoding="utf-8", errors="ignore")
                pkg_json = json.loads(pkg_content)
                deps = pkg_json.get("dependencies", {})

                for pkg_name, pkg_version in deps.items():
                    # NPM 包需要查询 npm registry（这里简化，标记为 Unknown）
                    dep = {
                        "name": pkg_name,
                        "version": pkg_version,
                        "license": "Unknown",
                        "pypi_license": "NPM package",
                        "is_copyleft": False  # NPM 大部分不是 copyleft
                    }

                    dependencies.append(dep)

            except Exception as e:
                pass

        return ToolResult(
            success=True,
            data={
                "total_dependencies": len(dependencies),
                "dependencies": dependencies,
                "copyleft_deps": copyleft_deps,
                "copyleft_count": len(copyleft_deps),
                "source": "fallback"
            },
            source="fallback",
            message=f"[OK] 检测到 {len(dependencies)} 个依赖包，其中 {len(copyleft_deps)} 个是 copyleft (回退模式)"
        )

    def _fetch_pypi_license(self, package_name: str) -> Dict:
        """
        从 PyPI API 获取包的许可证信息

        Args:
            package_name: 包名（如 "requests"）

        Returns:
            {
                "license": "Apache License 2.0",
                "info": {...}
            }
        """
        # 检查缓存
        if package_name in self.pypi_cache:
            return self.pypi_cache[package_name]

        try:
            url = f"https://pypi.org/pypi/{package_name}/json"
            response = requests.get(url, timeout=5)

            if response.status_code == 200:
                data = response.json()
                info = data.get("info", {})
                license_str = info.get("license", "Unknown")

                result = {
                    "license": license_str,
                    "info": info
                }

                # 缓存结果
                self.pypi_cache[package_name] = result
                return result

        except Exception as e:
            pass

        # 失败返回 Unknown
        return {"license": "Unknown", "info": {}}

    def _parse_requirement(self, line: str) -> Tuple[str, str]:
        """
        解析 requirements.txt 的一行

        Args:
            line: 如 "requests==2.28.0" 或 "numpy>=1.20.0"

        Returns:
            (package_name, version)
        """
        # 移除注释
        if '#' in line:
            line = line.split('#')[0].strip()

        # 解析包名和版本
        match = re.match(r'^([a-zA-Z0-9_-]+)(.*)$', line)
        if match:
            pkg_name = match.group(1)
            version_spec = match.group(2).strip()
            return pkg_name, version_spec

        return line, "unknown"

    def _is_copyleft(self, license_str: str) -> bool:
        """
        判断许可证是否是 copyleft

        Copyleft 许可证：
        - GPL (GNU General Public License)
        - LGPL (GNU Lesser General Public License)
        - MPL (Mozilla Public License)
        - AGPL (GNU Affero General Public License)
        - EPL (Eclipse Public License)

        非 Copyleft：
        - MIT
        - Apache-2.0
        - BSD (2-clause, 3-clause)
        """
        if not license_str or license_str == "Unknown":
            return False

        license_upper = license_str.upper()

        copyleft_keywords = [
            "GNU GENERAL PUBLIC LICENSE",
            "GNU LESSER GENERAL PUBLIC LICENSE",
            "GPL",
            "LGPL",
            "MOZILLA PUBLIC LICENSE",
            "MPL",
            "GNU AFFERO GENERAL PUBLIC LICENSE",
            "AGPL",
            "ECLIPSE PUBLIC LICENSE",
            "EPL"
        ]

        for keyword in copyleft_keywords:
            if keyword in license_upper:
                return True

        return False


# ======================
# 工具 4: check_binary_files
# ======================

class CheckBinaryFilesTool:
    """
    二进制文件检测工具

    GPL要求如果分发二进制文件，必须同时提供完整可构建的源代码
    """

    def __init__(self, scancode_wrapper: Optional[ScanCodeWrapper] = None, project_dir: Optional[str] = None):
        self.scancode = scancode_wrapper
        self.project_dir = Path(project_dir) if project_dir else None

    def check(self) -> ToolResult:
        """执行检测"""
        # 策略1: 优先使用 ScanCode
        if self.scancode and self.scancode.is_available():
            return self._check_with_scancode()

        # 策略2: 回退到自定义实现
        return self._check_fallback()

    def _check_with_scancode(self) -> ToolResult:
        """使用 ScanCode 检测"""
        try:
            # ScanCode 会在扫描结果中标记二进制文件
            # 这里我们简化实现，使用回退模式
            return self._check_fallback()
        except Exception as e:
            return self._check_fallback()

    def _check_fallback(self) -> ToolResult:
        """回退到自定义实现"""
        if not self.project_dir:
            return ToolResult(
                success=False,
                data={"has_binaries": False},
                source="fallback",
                message="回退模式需要 project_dir 参数"
            )

        binary_extensions = [
            '.exe', '.dll', '.so', '.dylib', '.a', '.lib',
            '.apk', '.ipa', '.app', '.bin', '.rom', '.fw',
            '.jar', '.war', '.ear', '.class', '.o', '.obj'
        ]

        binary_files = []
        for ext in binary_extensions:
            for bin_file in self.project_dir.rglob(f"*{ext}"):
                if self._should_skip_directory(bin_file):
                    continue
                binary_files.append(str(bin_file.relative_to(self.project_dir)))
                if len(binary_files) >= 20:
                    break
            if len(binary_files) >= 20:
                break

        if binary_files:
            return ToolResult(
                success=True,
                data={
                    "has_binaries": True,
                    "binary_files": binary_files,
                    "count": len(binary_files)
                },
                source="fallback",
                message=f"[WARNING] 找到 {len(binary_files)} 个二进制文件\n注意: GPL要求如果分发二进制，必须同时提供完整可构建的源代码"
            )
        else:
            return ToolResult(
                success=True,
                data={"has_binaries": False, "binary_files": [], "count": 0},
                source="fallback",
                message="[OK] 未发现二进制文件"
            )

    def _should_skip_directory(self, file_path: Path) -> bool:
        """判断是否跳过该目录"""
        skip_dirs = {
            "node_modules", "venv", ".venv", "env", "virtualenv",
            "__pycache__", ".git", ".svn", "target", "build",
            "dist", "out", "bin", "obj", ".m2", "gradle"
        }
        try:
            return any(part in skip_dirs for part in file_path.parts)
        except Exception:
            return False


# ======================
# 工具 5: check_git_info
# ======================

class CheckGitInfoTool:
    """
    Git仓库信息检测工具

    用于判断是否有完整的版本历史记录
    """

    def __init__(self, scancode_wrapper: Optional[ScanCodeWrapper] = None, project_dir: Optional[str] = None):
        self.scancode = scancode_wrapper
        self.project_dir = Path(project_dir) if project_dir else None

    def check(self) -> ToolResult:
        """执行检测"""
        if not self.project_dir:
            return ToolResult(
                success=False,
                data={},
                source="fallback",
                message="需要 project_dir 参数"
            )

        import subprocess

        try:
            git_dir = self.project_dir / ".git"
            if not git_dir.exists():
                return ToolResult(
                    success=False,
                    data={"is_git_repo": False},
                    source="fallback",
                    message="[X] 不是Git仓库"
                )

            result = {"is_git_repo": True}

            # 获取远程URL
            try:
                remote_result = subprocess.run(
                    ["git", "-C", str(self.project_dir), "remote", "-v"],
                    capture_output=True, text=True, timeout=10
                )
                if remote_result.returncode == 0:
                    result["remote_url"] = remote_result.stdout.strip()
            except Exception:
                pass

            # 获取提交历史
            try:
                log_result = subprocess.run(
                    ["git", "-C", str(self.project_dir), "log", "--oneline", "-10"],
                    capture_output=True, text=True, timeout=10
                )
                if log_result.returncode == 0:
                    commits = [c for c in log_result.stdout.strip().split('\n') if c]
                    result["recent_commits"] = commits
                    result["commit_count"] = len(commits)
            except Exception:
                pass

            return ToolResult(
                success=True,
                data=result,
                source="fallback",
                message=f"[OK] 是Git仓库"
            )

        except Exception as e:
            return ToolResult(
                success=False,
                data={"is_git_repo": False},
                source="fallback",
                message=f"[X] 检查Git信息时出错: {e}"
            )


# ======================
# 工具 6: check_eula
# ======================

class CheckEulaTool:
    """
    EULA/用户协议检测工具

    某些限制性条款可能与开源许可证冲突
    """

    def __init__(self, scancode_wrapper: Optional[ScanCodeWrapper] = None, project_dir: Optional[str] = None):
        self.scancode = scancode_wrapper
        self.project_dir = Path(project_dir) if project_dir else None

    def check(self) -> ToolResult:
        """执行检测"""
        if not self.project_dir:
            return ToolResult(
                success=False,
                data={"has_eula": False},
                source="fallback",
                message="需要 project_dir 参数"
            )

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
            return ToolResult(
                success=True,
                data={"has_eula": True, "eula_files": found_files},
                source="fallback",
                message=f"[WARNING] 找到 {len(found_files)} 个EULA/协议文件\n注意: 需要检查这些文件是否包含与开源许可证冲突的限制性条款"
            )
        else:
            return ToolResult(
                success=True,
                data={"has_eula": False, "eula_files": []},
                source="fallback",
                message="[OK] 未找到EULA或用户协议文件"
            )


# ======================
# 工具 7: check_ui_notices
# ======================

class CheckUINoticesTool:
    """
    UI许可证通知检测工具

    GPL要求在交互式界面中显示版权和许可证信息
    """

    def __init__(self, scancode_wrapper: Optional[ScanCodeWrapper] = None, project_dir: Optional[str] = None):
        self.scancode = scancode_wrapper
        self.project_dir = Path(project_dir) if project_dir else None

    def check(self) -> ToolResult:
        """执行检测"""
        if not self.project_dir:
            return ToolResult(
                success=False,
                data={},
                source="fallback",
                message="需要 project_dir 参数"
            )

        # 检查常见的UI文件
        ui_patterns = {
            "web": ["index.html", "*.html", "app.html"],
            "desktop": ["main.qml", "*.ui", "mainwindow.ui"],
            "mobile": ["MainActivity.java", "AppDelegate.swift"]
        }

        found_ui_files = []

        for ui_type, patterns in ui_patterns.items():
            for pattern in patterns:
                for ui_file in self.project_dir.rglob(pattern):
                    if self._should_skip_directory(ui_file):
                        continue
                    found_ui_files.append({
                        "type": ui_type,
                        "file": str(ui_file.relative_to(self.project_dir))
                    })
                    if len(found_ui_files) >= 10:
                        break
                if len(found_ui_files) >= 10:
                    break

        if found_ui_files:
            return ToolResult(
                success=True,
                data={
                    "has_ui_files": True,
                    "ui_files": found_ui_files[:10],
                    "ui_types": list(set(f["type"] for f in found_ui_files))
                },
                source="fallback",
                message=f"[WARNING] 检测到UI文件: {list(set(f['type'] for f in found_ui_files))}\n注意: GPL v3要求在交互式界面中显示版权和许可证信息，静态文件无法验证运行时通知"
            )
        else:
            return ToolResult(
                success=True,
                data={"has_ui_files": False, "ui_files": [], "ui_types": []},
                source="fallback",
                message="[OK] 未检测到UI文件或未找到GUI/网页界面"
            )

    def _should_skip_directory(self, file_path: Path) -> bool:
        """判断是否跳过该目录"""
        skip_dirs = {
            "node_modules", "venv", ".venv", "env", "virtualenv",
            "__pycache__", ".git", ".svn", "target", "build",
            "dist", "out", "bin", "obj", ".m2", "gradle"
        }
        try:
            return any(part in skip_dirs for part in file_path.parts)
        except Exception:
            return False


# ======================
# 工具 8: check_readme_license
# ======================

class CheckReadmeLicenseTool:
    """
    README许可证声明检测工具

    检查README文件中的许可证声明和第三方库归属信息
    """

    def __init__(self, scancode_wrapper: Optional[ScanCodeWrapper] = None, project_dir: Optional[str] = None):
        self.scancode = scancode_wrapper
        self.project_dir = Path(project_dir) if project_dir else None

    def check(self) -> ToolResult:
        """执行检测"""
        if not self.project_dir:
            return ToolResult(
                success=False,
                data={},
                source="fallback",
                message="需要 project_dir 参数"
            )

        readme_files = ["README.md", "README.txt", "README"]

        for readme_file in readme_files:
            readme_path = self.project_dir / readme_file
            if readme_path.exists():
                try:
                    content = readme_path.read_text(encoding="utf-8", errors="ignore")

                    # 检查是否包含License章节
                    has_license_section = bool(re.search(
                        r'##.*License|##.*许可|License:|许可证:',
                        content,
                        re.IGNORECASE
                    ))

                    # 检查是否包含第三方库声明
                    has_third_party = bool(re.search(
                        r'third.?party|第三方|acknowledge|感谢|credit',
                        content,
                        re.IGNORECASE
                    ))

                    return ToolResult(
                        success=True,
                        data={
                            "has_readme": True,
                            "readme_file": readme_file,
                            "has_license_section": has_license_section,
                            "has_third_party_notice": has_third_party,
                            "content_preview": content[:500]
                        },
                        source="fallback",
                        message=f"[OK] 找到README文件: {readme_file}" +
                               (f"\n包含License章节: {'是' if has_license_section else '否'}" if has_license_section or not has_third_party else f"\n包含第三方声明: {'是' if has_third_party else '否'}")
                    )
                except Exception as e:
                    continue

        return ToolResult(
            success=False,
            data={"has_readme": False},
            source="fallback",
            message="[X] 未找到README文件"
        )


# ======================
# 工具 9: check_notice_file
# ======================

class CheckNoticeFileTool:
    """
    NOTICE文件检测工具

    Apache许可证要求保留并传递NOTICE文件
    """

    def __init__(self, scancode_wrapper: Optional[ScanCodeWrapper] = None, project_dir: Optional[str] = None):
        self.scancode = scancode_wrapper
        self.project_dir = Path(project_dir) if project_dir else None

    def check(self) -> ToolResult:
        """执行检测"""
        if not self.project_dir:
            return ToolResult(
                success=False,
                data={"has_notice": False},
                source="fallback",
                message="需要 project_dir 参数"
            )

        notice_files = ["NOTICE", "NOTICE.txt", "NOTICE.md"]

        for notice_file in notice_files:
            notice_path = self.project_dir / notice_file
            if notice_path.exists():
                try:
                    content = notice_path.read_text(encoding="utf-8", errors="ignore")
                    return ToolResult(
                        success=True,
                        data={
                            "has_notice": True,
                            "notice_file": notice_file,
                            "content_preview": content[:500]
                        },
                        source="fallback",
                        message=f"[OK] 找到NOTICE文件: {notice_file}"
                    )
                except Exception as e:
                    return ToolResult(
                        success=True,
                        data={"has_notice": True, "notice_file": notice_file, "content_preview": ""},
                        source="fallback",
                        message=f"[OK] 找到NOTICE文件: {notice_file} (读取失败)"
                    )

        return ToolResult(
            success=True,
            data={"has_notice": False, "notice_file": None},
            source="fallback",
            message="[X] 未找到NOTICE文件（Apache许可证项目可能需要NOTICE文件）"
        )


# ======================
# 工具 10: check_build_scripts
# ======================

class CheckBuildScriptsTool:
    """
    构建脚本检测工具

    检查项目中的构建脚本和配置文件
    """

    def __init__(self, scancode_wrapper: Optional[ScanCodeWrapper] = None, project_dir: Optional[str] = None):
        self.scancode = scancode_wrapper
        self.project_dir = Path(project_dir) if project_dir else None

    def check(self) -> ToolResult:
        """执行检测"""
        if not self.project_dir:
            return ToolResult(
                success=False,
                data={"found_scripts": []},
                source="fallback",
                message="需要 project_dir 参数"
            )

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
                found_files.append({"file": file, "description": desc})

        if found_files:
            return ToolResult(
                success=True,
                data={
                    "has_build_scripts": True,
                    "found_scripts": found_files,
                    "count": len(found_files)
                },
                source="fallback",
                message=f"[OK] 找到 {len(found_files)} 个构建脚本"
            )
        else:
            return ToolResult(
                success=True,
                data={"has_build_scripts": False, "found_scripts": [], "count": 0},
                source="fallback",
                message="[X] 未找到常见构建脚本"
            )


# ======================
# 工具 11: check_linking_type
# ======================

class CheckLinkingTypeTool:
    """
    链接类型检测工具

    检测项目是静态链接还是动态链接
    """

    def __init__(self, scancode_wrapper: Optional[ScanCodeWrapper] = None, project_dir: Optional[str] = None):
        self.scancode = scancode_wrapper
        self.project_dir = Path(project_dir) if project_dir else None

    def check(self) -> ToolResult:
        """执行检测"""
        if not self.project_dir:
            return ToolResult(
                success=False,
                data={},
                source="fallback",
                message="需要 project_dir 参数"
            )

        # 检查CMakeLists.txt中的链接选项
        linking_type = "unknown"
        evidence = []

        cmake_file = self.project_dir / "CMakeLists.txt"
        if cmake_file.exists():
            try:
                content = cmake_file.read_text(encoding="utf-8", errors="ignore")
                if "STATIC" in content.upper() and "SHARED" not in content.upper():
                    linking_type = "static"
                    evidence.append("CMakeLists.txt 中找到STATIC链接")
                elif "SHARED" in content.upper():
                    linking_type = "dynamic"
                    evidence.append("CMakeLists.txt 中找到SHARED链接")
            except Exception:
                pass

        # 检查Makefile
        makefile = self.project_dir / "Makefile"
        if makefile.exists():
            try:
                content = makefile.read_text(encoding="utf-8", errors="ignore")
                if "-static" in content or ".a" in content:
                    linking_type = "static"
                    evidence.append("Makefile 中找到静态链接选项")
                elif ".so" in content or ".dll" in content:
                    linking_type = "dynamic"
                    evidence.append("Makefile 中找到动态链接选项")
            except Exception:
                pass

        return ToolResult(
            success=True,
            data={
                "linking_type": linking_type,
                "evidence": evidence
            },
            source="fallback",
            message=f"[OK] 检测到链接类型: {linking_type}"
        )


# ======================
# 工具 12: check_object_files
# ======================

class CheckObjectFilesTool:
    """
    目标文件检测工具

    检测项目中的.o、.obj等编译目标文件
    """

    def __init__(self, scancode_wrapper: Optional[ScanCodeWrapper] = None, project_dir: Optional[str] = None):
        self.scancode = scancode_wrapper
        self.project_dir = Path(project_dir) if project_dir else None

    def check(self) -> ToolResult:
        """执行检测"""
        if not self.project_dir:
            return ToolResult(
                success=False,
                data={"has_object_files": False},
                source="fallback",
                message="需要 project_dir 参数"
            )

        object_extensions = ['.o', '.obj', '.a', '.lib']
        object_files = []

        for ext in object_extensions:
            for obj_file in self.project_dir.rglob(f"*{ext}"):
                if self._should_skip_directory(obj_file):
                    continue
                object_files.append(str(obj_file.relative_to(self.project_dir)))
                if len(object_files) >= 20:
                    break
            if len(object_files) >= 20:
                break

        if object_files:
            return ToolResult(
                success=True,
                data={
                    "has_object_files": True,
                    "object_files": object_files,
                    "count": len(object_files)
                },
                source="fallback",
                message=f"[WARNING] 找到 {len(object_files)} 个目标文件"
            )
        else:
            return ToolResult(
                success=True,
                data={"has_object_files": False, "object_files": [], "count": 0},
                source="fallback",
                message="[OK] 未发现目标文件"
            )

    def _should_skip_directory(self, file_path: Path) -> bool:
        """判断是否跳过该目录"""
        skip_dirs = {
            "node_modules", "venv", ".venv", "env", "virtualenv",
            "__pycache__", ".git", ".svn", "target", "build",
            "dist", "out", "bin", "obj", ".m2", "gradle"
        }
        try:
            return any(part in skip_dirs for part in file_path.parts)
        except Exception:
            return False


# ======================
# 工具 13: check_code_clones (SourcererCC)
# ======================

class CheckCodeClonesTool:
    """
    代码克隆检测工具 - 基于 SourcererCC

    检测被检测项目中是否存在来自已知开源项目的克隆代码，
    并关联源项目的许可证类型，判断是否存在 copyleft 许可证的代码复用。
    """

    def __init__(
        self,
        sourcerercc_wrapper: Optional['SourcererCCWrapper'] = None,
        project_dir: Optional[str] = None
    ):
        """
        参数:
            sourcerercc_wrapper: SourcererCC 封装实例（可选）
            project_dir: 被检测项目目录
        """
        self.sourcerercc = sourcerercc_wrapper
        self.project_dir = Path(project_dir) if project_dir else None

    def check(self) -> ToolResult:
        """
        执行代码克隆检测

        返回:
            ToolResult {
                success: bool,
                data: {
                    "has_clones": True/False,
                    "total_clone_pairs": 3,
                    "clone_pairs": [...],
                    "summary": {
                        "by_license": {"GPL-3.0": 2, "MIT": 1},
                        "copyleft_clone_count": 2,
                        "has_copyleft_clones": True
                    }
                },
                source: "sourcerercc"
            }
        """
        if not self.sourcerercc:
            return ToolResult(
                success=False,
                data={"has_clones": False, "total_clone_pairs": 0,
                      "clone_pairs": [], "summary": {}},
                source="sourcerercc",
                message="SourcererCC 未启用"
            )

        if not self.project_dir:
            return ToolResult(
                success=False,
                data={"has_clones": False, "total_clone_pairs": 0,
                      "clone_pairs": [], "summary": {}},
                source="sourcerercc",
                message="未指定项目目录"
            )

        if not self.sourcerercc.is_available():
            return ToolResult(
                success=False,
                data={"has_clones": False, "total_clone_pairs": 0,
                      "clone_pairs": [], "summary": {}},
                source="sourcerercc",
                message="SourcererCC 不可用（未安装或数据库为空）"
            )

        try:
            result = self.sourcerercc.detect(str(self.project_dir))

            if result is None:
                return ToolResult(
                    success=False,
                    data={"has_clones": False, "total_clone_pairs": 0,
                          "clone_pairs": [], "summary": {}},
                    source="sourcerercc",
                    message="代码克隆检测执行失败"
                )

            total = result.get("total_clone_pairs", 0)
            summary = result.get("summary", {})
            copyleft_count = summary.get("copyleft_clone_count", 0)

            if total > 0:
                by_license = summary.get("by_license", {})
                license_str = ", ".join(
                    f"{lic}: {cnt}" for lic, cnt in by_license.items()
                )
                msg = (f"[WARNING] 检测到 {total} 个克隆代码对"
                       f"（其中 copyleft: {copyleft_count} 个）"
                       f"\n许可证分布: {license_str}")
            else:
                msg = "[OK] 未检测到克隆代码"

            return ToolResult(
                success=True,
                data=result,
                source="sourcerercc",
                message=msg
            )

        except Exception as e:
            return ToolResult(
                success=False,
                data={"has_clones": False, "total_clone_pairs": 0,
                      "clone_pairs": [], "summary": {}},
                source="sourcerercc",
                message=f"代码克隆检测出错: {e}"
            )


# ======================
# 工厂函数：创建增强工具
# ======================

def create_enhanced_tools(
    scancode_wrapper: Optional[ScanCodeWrapper],
    project_dir: str,
    sourcerercc_wrapper: Optional['SourcererCCWrapper'] = None
) -> Dict:
    """
    创建增强工具集

    Args:
        scancode_wrapper: ScanCode 封装实例（可选）
        project_dir: 项目目录
        sourcerercc_wrapper: SourcererCC 封装实例（可选，None 时克隆检测工具返回不可用）

    Returns:
        包含所有13个工具的字典
    """
    return {
        "check_license_file": CheckLicenseFileTool(scancode_wrapper, project_dir),
        "check_source_file_headers": CheckSourceFileHeadersTool(scancode_wrapper, project_dir),
        "check_dependencies": CheckDependenciesTool(scancode_wrapper, project_dir),
        "check_binary_files": CheckBinaryFilesTool(scancode_wrapper, project_dir),
        "check_git_info": CheckGitInfoTool(scancode_wrapper, project_dir),
        "check_eula": CheckEulaTool(scancode_wrapper, project_dir),
        "check_ui_notices": CheckUINoticesTool(scancode_wrapper, project_dir),
        "check_readme_license": CheckReadmeLicenseTool(scancode_wrapper, project_dir),
        "check_notice_file": CheckNoticeFileTool(scancode_wrapper, project_dir),
        "check_build_scripts": CheckBuildScriptsTool(scancode_wrapper, project_dir),
        "check_linking_type": CheckLinkingTypeTool(scancode_wrapper, project_dir),
        "check_object_files": CheckObjectFilesTool(scancode_wrapper, project_dir),
        "check_code_clones": CheckCodeClonesTool(sourcerercc_wrapper, project_dir),
    }


def enhanced_tools_to_agent_tools(enhanced_tools: Dict) -> List:
    """
    将增强工具字典转换为 ReActAgent 可用的 Tool 对象列表

    Args:
        enhanced_tools: create_enhanced_tools() 返回的工具字典

    Returns:
        List[Tool]: ReActAgent 可用的工具对象列表
    """
    from dataclasses import dataclass

    @dataclass
    class Tool:
        """工具定义（兼容 ReActAgent）"""
        name: str
        func: callable
        description: str
        parameters: Dict[str, str]

        def to_schema(self) -> str:
            """转换为可读的schema格式"""
            params_str = ", ".join([f"{k}: {v}" for k, v in self.parameters.items()])
            return f"{self.name}({params_str}): {self.description}"

    tools = []

    # 工具描述映射
    tool_descriptions = {
        "check_license_file": "检查LICENSE文件，识别许可证类型（GPL/MIT/Apache等）",
        "check_source_file_headers": "检查源文件头部的版权和许可证声明（采样前50个文件）",
        "check_dependencies": "检查依赖包（requirements.txt, package.json等），检测copyleft许可证",
        "check_binary_files": "检查项目中的二进制文件（.so, .dll, .exe等）",
        "check_git_info": "检查Git仓库信息（远程仓库、分支等）",
        "check_eula": "检查EULA（终端用户许可协议）文件",
        "check_ui_notices": "检查UI中的法律通知（About对话框、设置页面等）",
        "check_readme_license": "检查README文件中的许可证声明",
        "check_notice_file": "检查NOTICE文件（第三方库声明）",
        "check_build_scripts": "检查构建脚本（build.gradle, CMakeLists.txt等）",
        "check_linking_type": "检查链接方式（静态链接 vs 动态链接）",
        "check_object_files": "检查对象文件（.o, .obj, .a, .lib等）",
        "check_code_clones": "使用SourcererCC检测代码克隆（与已知开源项目的代码相似度比对，关联许可证类型）"
    }

    for tool_name, tool_instance in enhanced_tools.items():
        # 创建一个包装函数，将 tool.check() 的结果转换为字符串
        def make_tool_wrapper(t):
            def wrapper(**kwargs):
                result = t.check()
                # 返回格式化的字符串结果
                if result.success:
                    return f"{result.message}\n数据: {result.data}"
                else:
                    return f"失败: {result.message}"
            return wrapper

        tools.append(Tool(
            name=tool_name,
            func=make_tool_wrapper(tool_instance),
            description=tool_descriptions.get(tool_name, f"工具: {tool_name}"),
            parameters={}  # 增强工具不需要参数
        ))

    return tools


# ======================
# 测试代码
# ======================

if __name__ == "__main__":
    print("Testing Enhanced Detection Tools")
    print("="*70)

    # Test 1: Using ComfyUI scan results
    print("\nTest 1: Using ScanCode Results")
    print("-"*70)

    scancode = ScanCodeWrapper()
    scancode.load_existing_results("E:/BiShe/comfyui_scan_results.json")

    tools = create_enhanced_tools(scancode, "E:/BiShe/ComfyUI-master")

    # Test check_license_file
    print("\n[1] Testing check_license_file")
    result = tools["check_license_file"].check()
    print(f"   Success: {result.success}")
    print(f"   Source: {result.source}")
    # Safe print: remove non-ASCII characters
    safe_message = result.message.encode('ascii', 'ignore').decode('ascii')
    print(f"   Message: {safe_message}")
    if result.success:
        print(f"   License: {result.data['license_type']}")
        print(f"   Confidence: {result.data['confidence']}")

    # Test check_source_file_headers
    print("\n[2] Testing check_source_file_headers")
    result = tools["check_source_file_headers"].check(max_files=50)
    print(f"   Success: {result.success}")
    print(f"   Source: {result.source}")
    safe_message = result.message.encode('ascii', 'ignore').decode('ascii')
    print(f"   Message: {safe_message}")
    if result.success:
        print(f"   Total Files: {result.data['total_files']}")
        print(f"   Files with Copyrights: {result.data['files_with_copyrights']}")
        print(f"   Missing Ratio: {result.data['missing_ratio']:.1%}")

        if result.data.get('external_copyrights'):
            print(f"\n   External Copyrights:")
            for company, files in list(result.data['external_copyrights'].items())[:3]:
                print(f"     - {company}: {len(files)} files")

    # Test check_dependencies
    print("\n[3] Testing check_dependencies")
    result = tools["check_dependencies"].check()
    print(f"   Success: {result.success}")
    print(f"   Source: {result.source}")
    safe_message = result.message.encode('ascii', 'ignore').decode('ascii')
    print(f"   Message: {safe_message}")
    if result.success:
        print(f"   Total Dependencies: {result.data['total_dependencies']}")
        print(f"   Copyleft Dependencies: {result.data['copyleft_count']}")
        if result.data['copyleft_count'] > 0:
            print(f"\n   Copyleft Dependencies:")
            for dep in result.data['copyleft_deps'][:5]:
                print(f"     - {dep['name']} ({dep['pypi_license']})")

    print("\n" + "="*70)
    print("Test Complete")
