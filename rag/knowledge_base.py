"""
RAG (Retrieval-Augmented Generation) 知识库模块

为许可证规则生成提供权威知识检索支持。
基于 ChromaDB 向量数据库 + sentence-transformers 嵌入模型。
"""

import json
import os
from pathlib import Path
from typing import List, Dict, Optional


class LicenseKnowledgeBase:
    """许可证合规知识库"""

    def __init__(self, kb_dir: str = None, use_embedding: bool = True):
        if kb_dir is None:
            kb_dir = str(Path(__file__).parent / "knowledge_base")
        self.kb_dir = Path(kb_dir)
        self.use_embedding = use_embedding
        self.documents: List[Dict] = []
        self._encoder = None
        self._collection = None
        self._chroma_client = None

        # 加载所有知识文档
        self._load_documents()

        # 如果使用向量检索，初始化 ChromaDB
        if self.use_embedding and self.documents:
            self._init_vector_store()

    def _load_documents(self):
        """加载所有知识文档"""
        # 加载 JSONL 文件
        for jsonl_file in self.kb_dir.rglob("*.jsonl"):
            with open(jsonl_file, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        doc = json.loads(line)
                        doc["_source_file"] = jsonl_file.name
                        self.documents.append(doc)
                    except json.JSONDecodeError:
                        continue

        print(f"[RAG] 加载了 {len(self.documents)} 条知识文档")

    def _init_vector_store(self):
        """初始化 ChromaDB 向量存储"""
        try:
            import chromadb
        except ImportError:
            print("[RAG] chromadb 未安装，使用关键词检索降级模式")
            self.use_embedding = False
            return

        try:
            from sentence_transformers import SentenceTransformer
            self._encoder = SentenceTransformer("all-MiniLM-L6-v2")
        except Exception as e:
            print(f"[RAG] sentence-transformers 加载失败 ({e})，使用关键词检索降级模式")
            self.use_embedding = False
            return

        # 初始化 ChromaDB（内存模式，无需持久化）
        self._chroma_client = chromadb.Client()
        self._collection = self._chroma_client.create_collection(
            name="license_knowledge",
            metadata={"hnsw:space": "cosine"}
        )

        # 构建文档文本和元数据
        texts = []
        metadatas = []
        ids = []

        for i, doc in enumerate(self.documents):
            text = self._doc_to_text(doc)
            texts.append(text)
            metadatas.append({
                "source": doc.get("source", "unknown"),
                "license": doc.get("license", doc.get("license_a", "unknown")),
                "category": doc.get("category", doc.get("violation", "general")),
                "source_file": doc.get("_source_file", ""),
            })
            ids.append(f"doc_{i}")

        # 批量编码
        embeddings = self._encoder.encode(texts, show_progress_bar=False).tolist()

        # 添加到集合
        self._collection.add(
            documents=texts,
            embeddings=embeddings,
            metadatas=metadatas,
            ids=ids
        )
        print(f"[RAG] 向量索引构建完成，{len(texts)} 条文档")

    def _doc_to_text(self, doc: Dict) -> str:
        """将文档转为可检索的文本"""
        parts = []
        # FAQ 类型
        if "question" in doc:
            parts.append(f"Q: {doc['question']}")
            parts.append(f"A: {doc['answer']}")
        # 合规指南类型
        elif "title" in doc and "description" in doc:
            parts.append(f"标题: {doc['title']}")
            parts.append(f"描述: {doc['description']}")
            if "check_method" in doc:
                parts.append(f"检查方法: {doc['check_method']}")
        # 兼容性类型
        elif "license_a" in doc:
            parts.append(f"许可证: {doc['license_a']} <-> {doc['license_b']}")
            parts.append(f"兼容: {doc.get('compatible', 'unknown')}")
            parts.append(f"说明: {doc.get('explanation', '')}")
        # 执法案例类型
        elif "case" in doc:
            parts.append(f"案例: {doc['case']}")
            parts.append(f"违规: {doc.get('violation', '')}")
            parts.append(f"描述: {doc.get('description', '')}")
            parts.append(f"教训: {doc.get('lesson', '')}")

        if "source" in doc:
            parts.append(f"来源: {doc['source']}")
        if "section" in doc:
            parts.append(f"条款: {doc['section']}")

        return "\n".join(parts)

    def retrieve(
        self,
        query: str,
        license_type: str = None,
        top_k: int = 8
    ) -> List[Dict]:
        """
        检索与查询相关的知识文档

        Args:
            query: 查询文本（通常是许可证原文片段）
            license_type: 许可证类型过滤（如 "GPL-3.0"）
            top_k: 返回结果数量

        Returns:
            相关文档列表
        """
        if self.use_embedding and self._collection:
            return self._retrieve_vector(query, license_type, top_k)
        else:
            return self._retrieve_keyword(query, license_type, top_k)

    def _retrieve_vector(
        self,
        query: str,
        license_type: str = None,
        top_k: int = 8
    ) -> List[Dict]:
        """向量检索"""
        query_embedding = self._encoder.encode([query]).tolist()

        # 构建过滤条件
        where_filter = None
        if license_type:
            where_filter = {"license": {"$contains": license_type.replace("-", "").replace(".", "")}}

        # 如果过滤条件太严格，先尝试有过滤，再无过滤
        results = self._collection.query(
            query_embeddings=query_embedding,
            n_results=min(top_k, len(self.documents)),
            where=where_filter,
        )

        # 如果过滤后结果太少，去掉过滤重试
        if not results["ids"][0] or len(results["ids"][0]) < top_k // 2:
            results = self._collection.query(
                query_embeddings=query_embedding,
                n_results=min(top_k, len(self.documents)),
            )

        # 转换结果
        retrieved = []
        for i, doc_id in enumerate(results["ids"][0]):
            idx = int(doc_id.split("_")[1])
            original_doc = self.documents[idx]
            retrieved.append({
                "content": results["documents"][0][i],
                "metadata": results["metadatas"][0][i],
                "distance": results["distances"][0][i] if "distances" in results else 0,
                "original": original_doc,
            })

        return retrieved

    def _retrieve_keyword(
        self,
        query: str,
        license_type: str = None,
        top_k: int = 8
    ) -> List[Dict]:
        """关键词检索（降级模式）"""
        query_lower = query.lower()
        query_words = set(query_lower.split())

        scored = []
        for i, doc in enumerate(self.documents):
            text = self._doc_to_text(doc).lower()
            doc_words = set(text.split())
            overlap = len(query_words & doc_words)

            # 许可证匹配加分
            license_match = True
            if license_type:
                doc_license = doc.get("license", doc.get("license_a", ""))
                license_match = license_type.lower() in doc_license.lower() if doc_license else False

            score = overlap + (10 if license_match else 0)
            if score > 0:
                scored.append((score, i, doc))

        scored.sort(key=lambda x: -x[0])

        results = []
        for score, idx, doc in scored[:top_k]:
            results.append({
                "content": self._doc_to_text(doc),
                "metadata": {
                    "source": doc.get("source", "unknown"),
                    "license": doc.get("license", doc.get("license_a", "unknown")),
                },
                "distance": 1.0 - score / max(len(query_words), 1),
                "original": doc,
            })

        return results

    def format_for_prompt(self, results: List[Dict]) -> str:
        """将检索结果格式化为可注入 prompt 的文本"""
        if not results:
            return ""

        sections = []
        for i, r in enumerate(results, 1):
            doc = r["original"]
            source = doc.get("source", "未知来源")

            # FAQ 格式
            if "question" in doc:
                sections.append(
                    f"[{i}] 来源: {source}\n"
                    f"    问题: {doc['question']}\n"
                    f"    答案: {doc['answer']}"
                )
            # 合规指南格式
            elif "title" in doc:
                sections.append(
                    f"[{i}] 来源: {source} ({doc.get('section', '')})\n"
                    f"    要求: {doc['title']}\n"
                    f"    详情: {doc['description']}"
                )
            # 兼容性格式
            elif "license_a" in doc:
                compat_str = "兼容" if doc.get("compatible") else "不兼容"
                sections.append(
                    f"[{i}] 来源: {source}\n"
                    f"    {doc['license_a']} 与 {doc['license_b']}: {compat_str}\n"
                    f"    说明: {doc.get('explanation', '')}"
                )
            # 执法案例格式
            elif "case" in doc:
                sections.append(
                    f"[{i}] 来源: {source}\n"
                    f"    案例: {doc['case']}\n"
                    f"    违规类型: {doc.get('violation', '')}\n"
                    f"    教训: {doc.get('lesson', '')}"
                )

        return "\n\n".join(sections)


if __name__ == "__main__":
    kb = LicenseKnowledgeBase()
    results = kb.retrieve("GPL 许可证要求提供源代码和保留版权声明", license_type="GPL-3.0", top_k=5)
    print(f"\n检索到 {len(results)} 条结果:\n")
    for r in results:
        print(f"[距离: {r['distance']:.4f}] {r['content'][:100]}...")
        print()
