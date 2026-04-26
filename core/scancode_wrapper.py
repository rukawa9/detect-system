"""
ScanCode Toolkit 封装
提供扫描和查询功能
"""

import subprocess
import json
import os
from pathlib import Path
from typing import Dict, List, Optional


class ScanCodeWrapper:
    """ScanCode 工具封装类"""

    def __init__(self, project_dir: str = None):
        """
        初始化 ScanCode Wrapper

        Args:
            project_dir: 项目目录路径
        """
        self.project_dir = project_dir
        self.results = None
        self.scanned = False

    def scan(self, project_dir: str = None) -> Optional[Dict]:
        """
        扫描项目

        Args:
            project_dir: 项目目录路径

        Returns:
            扫描结果字典，失败返回None
        """
        if project_dir:
            self.project_dir = project_dir

        if not self.project_dir:
            raise ValueError("未指定项目目录")

        # 输出文件路径
        output_file = os.path.join(self.project_dir, "scancode_results.json")

        print(f"[ScanCode] Scanning project: {self.project_dir}")
        print(f"[ScanCode] Output file: {output_file}")

        # 构建 ScanCode 命令
        cmd = [
            "scancode",
            "--license",           # 检测许可证
            "--copyright",          # 检测版权
            "--package",            # 检测包
            "--json-pp",            # JSON 格式（美化）
            output_file,
            self.project_dir
        ]

        print(f"[ScanCode] Executing: {' '.join(cmd)}")

        try:
            # 执行扫描
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=600  # 10分钟超时
            )

            if result.returncode != 0:
                print(f"[ScanCode] Scan failed: {result.stderr}")
                return None

            # Parse results
            try:
                with open(output_file, 'r', encoding='utf-8') as f:
                    self.results = json.load(f)
            except json.JSONDecodeError as e:
                print(f"[ScanCode] Failed to parse JSON: {e}")
                return None

            self.scanned = True

            # Print statistics
            files_count = len(self.results.get('files', []))
            packages_count = len(self.results.get('packages', []))
            deps_count = len(self.results.get('dependencies', []))

            print(f"[ScanCode] Scan complete:")
            print(f"   - Files: {files_count}")
            print(f"   - Packages: {packages_count}")
            print(f"   - Dependencies: {deps_count}")

            return self.results

        except subprocess.TimeoutExpired:
            print("[ScanCode] Scan timeout (10 minutes)")
            return None
        except FileNotFoundError:
            print("[ScanCode] scancode command not found")
            print("   Install: pip install scancode-toolkit")
            return None
        except Exception as e:
            print(f"[ScanCode] Scan error: {e}")
            return None

    def load_existing_results(self, results_file: str) -> bool:
        """
        Load existing scan results

        Args:
            results_file: JSON result file path

        Returns:
            True if successful, False otherwise
        """
        try:
            with open(results_file, 'r', encoding='utf-8') as f:
                self.results = json.load(f)

            self.scanned = True
            self.project_dir = os.path.dirname(results_file)

            print(f"[ScanCode] Loaded existing results: {results_file}")
            return True

        except Exception as e:
            print(f"[ScanCode] Failed to load results: {e}")
            return False

    def is_available(self) -> bool:
        """检查是否有可用的扫描结果"""
        return self.scanned and self.results is not None

    # ==================== 查询方法 ====================

    def get_project_license(self) -> Optional[str]:
        """
        获取项目许可证

        Returns:
            许可证SPDX标识（如 "GPL-3.0-only"）
        """
        if not self.is_available():
            return None

        # 策略1: 从 packages 获取（最准确，需要项目有标准包元数据）
        packages = self.results.get('packages', [])
        if packages:
            return packages[0].get('declared_license_expression_spdx')

        # 策略2: 从 files 中查找根目录 LICENSE 文件（回退）
        # 当项目没有 setup.py/pyproject.toml 时，packages 为空
        # 但 files 层面通常已检测到 LICENSE 文件的 license
        license_filenames = ('LICENSE', 'LICENSE.txt', 'LICENSE.md', 'COPYING', 'COPYING.txt')
        for f in self.results.get('files', []):
            path = f.get('path', '')
            # 提取纯文件名（兼容 / 和 \ 路径分隔符）
            fname = path.replace('\\', '/').rsplit('/', 1)[-1]
            if fname in license_filenames:
                spdx = f.get('detected_license_expression_spdx')
                if spdx:
                    return spdx

        return None

    def get_file_info(self, file_path: str) -> Optional[Dict]:
        """
        获取单个文件的信息

        Args:
            file_path: 文件路径（相对于项目根目录）

        Returns:
            {
                "path": "path/to/file.py",
                "license": "MIT",
                "copyrights": ["Copyright (c) NVIDIA"],
                "holders": ["NVIDIA CORPORATION"],
                "score": 100.0
            }
            如果文件不存在返回None
        """
        if not self.is_available():
            return None

        # 标准化路径
        file_path = file_path.replace('\\', '/')

        # 查找文件
        for f in self.results.get('files', []):
            if f['path'].replace('\\', '/') == file_path:
                return self._extract_file_info(f)

        return None

    def find_license_mismatches(self, min_score: float = 80.0) -> List[Dict]:
        """
        找到许可证冲突的文件

        Args:
            min_score: 最低匹配分数（默认80）

        Returns:
            [
                {
                    "path": "src/file.py",
                    "file_license": "MIT",
                    "project_license": "GPL-3.0",
                    "copyrights": ["Copyright (c) NVIDIA"],
                    "holders": ["NVIDIA CORPORATION"],
                    "score": 100.0
                }
            ]
        """
        if not self.is_available():
            return []

        project_license = self.get_project_license()
        if not project_license:
            return []

        mismatches = []

        for f in self.results.get('files', []):
            file_license = f.get('detected_license_expression_spdx')

            # 只检查有明确许可证的文件
            if file_license and file_license != project_license:
                score = self._get_license_score(f)

                # 过滤低置信度的结果
                if score >= min_score:
                    mismatches.append({
                        "path": f['path'],
                        "file_license": file_license,
                        "project_license": project_license,
                        "copyrights": f.get('copyrights', []),
                        "holders": [h.get('holder') for h in f.get('holders', [])],
                        "score": score
                    })

        return mismatches

    def find_files_without_copyrights(self) -> List[str]:
        """
        找到没有版权声明的文件

        Returns:
            文件路径列表
        """
        if not self.is_available():
            return []

        files_without = []

        for f in self.results.get('files', []):
            # 跳过非文件
            if f.get('type') != 'file':
                continue

            # 检查是否有版权
            copyrights = f.get('copyrights', [])
            if not copyrights:
                files_without.append(f['path'])

        return files_without

    def find_external_copyrights(self) -> Dict[str, List[Dict]]:
        """
        找到外部版权声明（推断代码复用）

        通过检测知名公司/组织的版权声明，推断代码来源

        Returns:
            {
                "NVIDIA": [
                    {"path": "file1.py", "license": "MIT"}
                ],
                "Google": [
                    {"path": "file2.py", "license": "Apache-2.0"}
                ]
            }
        """
        if not self.is_available():
            return {}

        external = {}

        # 常见的公司/组织关键词
        external_keywords = [
            'NVIDIA', 'Nvidia', 'NVIDIA CORPORATION',
            'Google', 'Alphabet',
            'Microsoft', 'Microsoft Corporation',
            'Facebook', 'Meta', 'Meta Platforms',
            'Apache Software Foundation',
            'Oracle', 'Oracle Corporation',
            'IBM', 'International Business Machines',
            'Intel', 'Intel Corporation',
            'AMD', 'Advanced Micro Devices',
            'Salesforce',
            'Amazon Web Services',
            'OpenAI'
        ]

        for f in self.results.get('files', []):
            copyrights = f.get('copyrights', [])

            for copyright in copyrights:
                # 检查是否包含外部关键词
                for keyword in external_keywords:
                    if keyword in copyright:
                        # 使用完整的关键词作为键
                        key = keyword
                        if key not in external:
                            external[key] = []

                        external[key].append({
                            "path": f['path'],
                            "license": f.get('detected_license_expression_spdx'),
                            "copyright": copyright
                        })
                        break

        return external

    def get_dependencies(self) -> List[Dict]:
        """
        获取依赖包

        Returns:
            依赖包列表
        """
        if not self.is_available():
            return []

        return self.results.get('dependencies', [])

    def get_statistics(self) -> Dict:
        """
        获取扫描统计信息

        Returns:
            {
                "total_files": 932,
                "files_with_licenses": 47,
                "files_with_copyrights": 34,
                "license_distribution": {"GPL-3.0-only": 1, "MIT": 20},
                "total_dependencies": 37
            }
        """
        if not self.is_available():
            return {}

        files = self.results.get('files', [])

        # 统计许可证
        license_count = {}
        for f in files:
            lic = f.get('detected_license_expression_spdx')
            if lic:
                license_count[lic] = license_count.get(lic, 0) + 1

        # 统计版权
        files_with_copyrights = len([f for f in files if f.get('copyrights')])

        return {
            "total_files": len(files),
            "files_with_licenses": len([f for f in files if f.get('detected_license_expression_spdx')]),
            "files_with_copyrights": files_with_copyrights,
            "license_distribution": license_count,
            "total_dependencies": len(self.get_dependencies())
        }

    # ==================== 辅助方法 ====================

    def _extract_file_info(self, file_info: Dict) -> Dict:
        """提取文件信息"""
        return {
            "path": file_info['path'],
            "type": file_info.get('type', 'file'),
            "license": file_info.get('detected_license_expression_spdx'),
            "copyrights": file_info.get('copyrights', []),
            "holders": [h.get('holder') for h in file_info.get('holders', [])],
            "authors": file_info.get('authors', []),
            "score": self._get_license_score(file_info)
        }

    def _get_license_score(self, file_info: Dict) -> float:
        """
        获取许可证匹配分数

        Args:
            file_info: 文件信息字典

        Returns:
            分数（0-100）
        """
        detections = file_info.get('license_detections', [])
        if detections and len(detections) > 0:
            return detections[0].get('score', 0.0)
        return 0.0
