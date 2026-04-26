r"""
SourcererCC Wrapper - 代码克隆检测

使用自定义 Python 3 tokenizer + Jaccard token 相似度匹配，
检测被检测项目中是否存在来自已知开源项目的克隆代码。

用法:
    wrapper = SourcererCCWrapper(db_dir="clone_database")
    result = wrapper.detect("some_project")
"""

import hashlib
import json
import os
import re
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Tuple


class SourcererCCWrapper:
    """代码克隆检测（基于 token 相似度匹配）"""

    COPYLEFT_KEYWORDS = [
        "GPL", "GPL-2.0", "GPL-3.0", "AGPL", "LGPL",
        "MPL", "CDDL", "EPL", "EUPL",
    ]

    DEFAULT_SEPARATORS = set(
        "; . [ ] ( ) ~ ! - + & * / % < > ^ | ? { } = # , \\ : $".split()
    )

    # Type-2 归一化：保留的 Python 关键字和内置名称
    _KEYWORDS = {
        # keywords
        "False", "None", "True", "and", "as", "assert", "async", "await",
        "break", "class", "continue", "def", "del", "elif", "else", "except",
        "finally", "for", "from", "global", "if", "import", "in", "is",
        "lambda", "nonlocal", "not", "or", "pass", "raise", "return", "try",
        "while", "with", "yield",
        # builtins
        "print", "len", "range", "int", "str", "float", "list", "dict",
        "set", "tuple", "bool", "bytes", "type", "isinstance", "issubclass",
        "hasattr", "getattr", "setattr", "delattr", "callable", "super",
        "property", "staticmethod", "classmethod", "object", "enumerate",
        "zip", "map", "filter", "sorted", "reversed", "iter", "next",
        "any", "all", "min", "max", "sum", "abs", "round", "open",
        "input", "hash", "id", "repr", "format", "chr", "ord", "hex", "oct",
        "bin", "dir", "vars", "locals", "globals", "help",
        # common type-like names
        "Optional", "List", "Dict", "Tuple", "Set", "Any", "Union",
        "Callable", "Generator", "Iterator", "Sequence", "Mapping",
        # exception types
        "Exception", "ValueError", "TypeError", "KeyError", "IndexError",
        "AttributeError", "RuntimeError", "StopIteration", "IOError",
        "OSError", "FileNotFoundError", "ImportError",
        # special placeholders (from literal normalization)
        "__STR__", "__NUM__", "__ID__",
    }

    def __init__(
        self,
        sourcerercc_dir: str = "",
        db_dir: str = "",
        similarity_threshold: float = 0.7,
        file_extensions: str = ".py",
        min_tokens: int = 10,
    ):
        self.sourcerercc_dir = Path(sourcerercc_dir).absolute() if sourcerercc_dir else Path(".")
        self.db_dir = Path(db_dir).absolute() if db_dir else Path(".")
        self.similarity_threshold = similarity_threshold
        self.file_extensions = file_extensions
        self.min_tokens = min_tokens
        self.metadata = self._load_metadata()

    # ================================================================
    # 公开接口
    # ================================================================

    def is_available(self) -> bool:
        """检查克隆检测是否可用（需要 db_dir 存在且有 metadata）"""
        return self.db_dir.exists() and bool(self.metadata)

    def detect(self, project_dir: str) -> Optional[Dict]:
        """
        检测项目中的克隆代码。

        流程:
          1. Tokenize 数据库项目 + 目标项目
          2. 对每个目标文件，与数据库文件做 Jaccard 相似度比较
          3. 返回超过阈值的克隆对
        """
        project_dir = Path(project_dir).absolute()

        if not self.is_available():
            print("[CloneDetect] 不可用（db_dir 或 metadata 缺失）")
            return None

        db_projects = self._get_db_projects()
        if not db_projects:
            print("[CloneDetect] 数据库为空")
            return self._empty_result()

        # Step 1: Tokenize 所有项目
        print("[CloneDetect] Step 1: Tokenize...")
        db_tokens = self._tokenize_projects(db_projects)
        target_tokens = self._tokenize_projects([str(project_dir)])

        if not target_tokens:
            print("[CloneDetect] 目标项目中没有匹配的源文件")
            return self._empty_result()

        print(f"[CloneDetect]   数据库 {len(db_tokens)} 个文件, "
              f"目标 {len(target_tokens)} 个文件")

        # Step 2: Jaccard 相似度匹配
        print("[CloneDetect] Step 2: 相似度匹配...")
        clone_pairs = self._find_clones(target_tokens, db_tokens, project_dir)

        # Step 3: 汇总结果
        print(f"[CloneDetect] Step 3: 发现 {len(clone_pairs)} 个克隆对")
        return self._build_result(clone_pairs)

    # ================================================================
    # Tokenize
    # ================================================================

    def _tokenize_projects(self, project_paths: List[str]) -> List[Dict]:
        """
        对多个项目做 token 化，返回文件列表。

        每个元素: {
            "path": Path, "project_path": str,
            "tokens": Counter, "token_list": List[str],
            "hash": str
        }
        """
        extensions = self.file_extensions.strip().split()
        results = []

        for proj_path in project_paths:
            proj_path = Path(proj_path)
            if not proj_path.exists():
                continue
            for filepath in self._walk_source_files(proj_path, extensions):
                info = self._tokenize_one_file(filepath, str(proj_path))
                if info:
                    results.append(info)

        return results

    def _tokenize_one_file(self, filepath: Path, project_path: str) -> Optional[Dict]:
        """对单个文件做 token 化（含 Type-2 归一化）"""
        try:
            content = filepath.read_bytes().decode("utf-8", errors="ignore")
            cleaned = self._remove_comments(content)

            # Type-1: 原始 tokens
            raw_tokens = self._tokenize(cleaned)

            # Type-2: 归一化 tokens（替换字面量 + 标识符）
            normalized_source = self._normalize_literals(cleaned)
            norm_tokens = self._tokenize(normalized_source)
            norm_tokens = self._normalize_identifiers(norm_tokens)

            if len(raw_tokens) < self.min_tokens:
                return None

            return {
                "path": filepath,
                "project_path": project_path,
                "tokens": Counter(raw_tokens),           # Type-1
                "norm_tokens": Counter(norm_tokens),     # Type-2
                "token_list": raw_tokens,
                "hash": hashlib.md5(" ".join(raw_tokens).encode("utf-8")).hexdigest(),
            }
        except Exception:
            return None

    def _walk_source_files(self, project_path: Path, extensions: List[str]) -> List[Path]:
        skip_dirs = {
            "__pycache__", ".git", "node_modules", "venv", ".venv",
            ".idea", ".vscode", "dist", "build", ".eggs",
        }
        results = []
        for root, dirs, files in os.walk(str(project_path)):
            dirs[:] = [d for d in dirs if d not in skip_dirs and not d.startswith(".")]
            for fname in files:
                if any(fname.endswith(ext) for ext in extensions):
                    results.append(Path(root) / fname)
        return sorted(results)

    def _remove_comments(self, source: str) -> str:
        source = re.sub(r'"""[\s\S]*?"""', '', source)
        source = re.sub(r"'''[\s\S]*?'''", '', source)
        source = re.sub(r'#[^\n]*', '', source)
        return source

    def _tokenize(self, source: str) -> List[str]:
        tokens = []
        current = []
        for ch in source:
            if ch in self.DEFAULT_SEPARATORS or ch.isspace():
                if current:
                    token = "".join(current)
                    if len(token) > 1:
                        tokens.append(token)
                    current = []
            else:
                current.append(ch)
        if current:
            token = "".join(current)
            if len(token) > 1:
                tokens.append(token)
        return tokens

    # ================================================================
    # Type-2 归一化
    # ================================================================

    @staticmethod
    def _normalize_literals(source: str) -> str:
        """将字符串字面量和数字字面量替换为占位符"""
        # 替换字符串字面量（双引号、单引号、f-string）
        result = re.sub(r'f?"[^"]*"', '__STR__', source)
        result = re.sub(r"f?'[^']*'", '__STR__', result)
        result = re.sub(r'f?"""[\s\S]*?"""', '__STR__', result)
        result = re.sub(r"f?'''[\s\S]*?'''", '__STR__', result)
        # 替换数字字面量（整数、浮点数）
        result = re.sub(r'\b\d+\.\d+\b', '__NUM__', result)
        result = re.sub(r'\b\d+\b', '__NUM__', result)
        return result

    def _normalize_identifiers(self, tokens: List[str]) -> List[str]:
        """将非关键字的标识符统一替换为 __ID__"""
        return [
            tok if tok in self._KEYWORDS else "__ID__"
            for tok in tokens
        ]

    # ================================================================
    # 克隆检测（Jaccard 相似度）
    # ================================================================

    def _compute_similarity(self, file_a: Dict, file_b: Dict) -> float:
        """
        计算两个文件的克隆相似度。

        综合三个维度:
        1. Type-1: 原始 token 的 containment（精确匹配）
        2. Type-2: 归一化 token 的 containment + T1 门控加权
        3. Type-3: 双向 containment + 反向覆盖率约束

        关键设计:
        - containment(A,B) = intersection / min(|A|, |B|)（小文件视角）
        - reverse_containment = intersection / max(|A|, |B|)（大文件视角）
        - Type-3 假阳性问题：小文件删减后，containment 高但 reverse 低
          真克隆 reverse ≥ 0.35，假阳性 reverse ≤ 0.25
        """
        raw_a, raw_b = file_a["tokens"], file_b["tokens"]
        norm_a, norm_b = file_a["norm_tokens"], file_b["norm_tokens"]

        def _containment(a: Counter, b: Counter) -> float:
            if not a or not b:
                return 0.0
            intersection = sum((a & b).values())
            min_size = min(sum(a.values()), sum(b.values()))
            return intersection / min_size if min_size else 0.0

        def _reverse_containment(a: Counter, b: Counter) -> float:
            """大文件视角：交集占大文件的比例（反向覆盖率）"""
            if not a or not b:
                return 0.0
            intersection = sum((a & b).values())
            max_size = max(sum(a.values()), sum(b.values()))
            return intersection / max_size if max_size else 0.0

        def _jaccard(a: Counter, b: Counter) -> float:
            if not a or not b:
                return 0.0
            intersection = sum((a & b).values())
            union = sum((a | b).values())
            return intersection / union if union else 0.0

        t1_score = _containment(raw_a, raw_b)
        t2_raw = _containment(norm_a, norm_b)
        jaccard_score = _jaccard(raw_a, raw_b)

        # Type-1: 精确匹配直接返回
        if t1_score >= self.similarity_threshold:
            return t1_score

        # Type-2/3 综合评分:
        # - t2_weighted: T1门控 + T2归一化 (检测标识符替换)
        # - T1 越高说明实际 token 重合越多，是克隆的可能性越大
        # - Type-3 (部分克隆): T1 也高，因为保留的函数结构完全相同
        # - 假阳性: T2 高但 T1 低（只是 Python 惯用模式相似）
        t2_weighted = 0.4 * t1_score + 0.6 * t2_raw

        # 反向覆盖率约束：防止小文件与所有大文件都产生误匹配
        # intersection / max(|A|, |B|): 大文件视角的覆盖比例
        # 真克隆 rev ≥ 0.35, 假阳性 rev ≤ 0.25
        # 用连续惩罚：rev 越低，t2_weighted 被衰减越多
        rev_raw = _reverse_containment(raw_a, raw_b)
        if rev_raw < 0.30:
            # 线性衰减: rev=0.30 时 factor=1.0, rev=0.15 时 factor=0.5
            rev_factor = max(0.5, rev_raw / 0.30)
            t2_weighted *= rev_factor

        return max(t2_weighted, jaccard_score)

    def _find_clones(
        self,
        target_files: List[Dict],
        db_files: List[Dict],
        project_dir: Path,
    ) -> List[Dict]:
        """对每个目标文件与所有数据库文件做相似度比较"""
        clone_pairs = []
        target_dir_str = str(project_dir)

        # 预计算 db 文件的 token 数量，用于快速过滤
        db_sizes = []
        for d_file in db_files:
            size = sum(d_file["tokens"].values())
            db_sizes.append(size)

        for t_file in target_files:
            t_size = sum(t_file["tokens"].values())
            # 目标文件太小的跳过
            if t_size < self.min_tokens:
                continue

            for idx, d_file in enumerate(db_files):
                d_size = db_sizes[idx]
                # 快速过滤：token 数量差异超过 3 倍的不可能 ≥ 0.7
                # 因为 containment = intersection / min(a, b) ≤ min(a,b)/min(a,b) = 1
                # 但如果 max/min > 3，即使小文件完全被包含，Jaccard 也会很低
                if d_size > 0 and t_size > 0:
                    ratio = max(t_size, d_size) / min(t_size, d_size)
                    if ratio > 3.0:
                        continue

                sim = self._compute_similarity(t_file, d_file)
                if sim >= self.similarity_threshold:
                    matched_project = self._find_matched_project(d_file["path"])
                    if not matched_project:
                        continue

                    proj_meta = self.metadata.get(matched_project, {})
                    matched_license = proj_meta.get("license", "Unknown")

                    clone_pairs.append({
                        "query_file": str(t_file["path"].relative_to(project_dir)),
                        "matched_file": str(d_file["path"]),
                        "matched_project": matched_project,
                        "matched_license": matched_license,
                        "is_copyleft": self._is_copyleft(matched_license),
                        "similarity": round(sim, 4),
                    })

        # 按 (query_file, matched_project) 去重，保留最高相似度
        best = {}
        for pair in clone_pairs:
            key = (pair["query_file"], pair["matched_project"])
            if key not in best or pair["similarity"] > best[key]["similarity"]:
                best[key] = pair

        return sorted(best.values(), key=lambda x: -x["similarity"])

    # ================================================================
    # 结果构建
    # ================================================================

    @staticmethod
    def _empty_result() -> Dict:
        return {
            "has_clones": False,
            "total_clone_pairs": 0,
            "clone_pairs": [],
            "summary": {},
        }

    def _build_result(self, clone_pairs: List[Dict]) -> Dict:
        by_license = {}
        copyleft_count = 0
        for pair in clone_pairs:
            lic = pair["matched_license"]
            by_license[lic] = by_license.get(lic, 0) + 1
            if pair["is_copyleft"]:
                copyleft_count += 1

        return {
            "has_clones": len(clone_pairs) > 0,
            "total_clone_pairs": len(clone_pairs),
            "clone_pairs": clone_pairs,
            "summary": {
                "by_license": by_license,
                "copyleft_clone_count": copyleft_count,
                "has_copyleft_clones": copyleft_count > 0,
            },
        }

    # ================================================================
    # 辅助方法
    # ================================================================

    def _load_metadata(self) -> Dict:
        metadata_path = self.db_dir / "metadata.json"
        if metadata_path.exists():
            with open(metadata_path, "r", encoding="utf-8") as f:
                return json.load(f)
        return {}

    def _get_db_projects(self) -> List[str]:
        projects = []
        if not self.db_dir.exists():
            return projects
        for item in sorted(self.db_dir.iterdir()):
            if not item.is_dir():
                continue
            has_source = any(
                f.suffix in ['.py', '.java', '.js', '.c', '.cpp', '.ts']
                for f in item.rglob('*') if f.is_file()
            )
            if has_source:
                projects.append(str(item))
        return projects

    def _find_matched_project(self, filepath: Path) -> Optional[str]:
        """从文件路径中找出对应的数据库项目名称"""
        filepath_str = str(filepath)
        for proj_name in self.metadata.keys():
            proj_path_str = str(self.db_dir / proj_name)
            if filepath_str.startswith(proj_path_str):
                return proj_name
        return None

    def _is_copyleft(self, license_str: str) -> bool:
        return any(kw.lower() in license_str.lower() for kw in self.COPYLEFT_KEYWORDS)
