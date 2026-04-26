"""
许可证规则生成器 - 创新点实现

功能：让LLM从许可证文本中提取法律义务，生成结构化规则库
优势：支持任意许可证（GPL、MIT、Apache等），实现语义级理解
支持：Anthropic Claude / 智谱AI / OpenAI
"""

import json
import re
from typing import Dict, List, Optional
from pathlib import Path
import anthropic
from openai import OpenAI


class LicenseRuleGenerator:
    """使用LLM从许可证文本生成规则库"""

    def __init__(
        self,
        api_key: Optional[str] = None,
        api_base: Optional[str] = None,
        model: Optional[str] = None,
        provider: str = "anthropic",
        knowledge_base=None
    ):
        """
        初始化规则生成器

        Args:
            api_key: API密钥，如果为None则从环境变量读取
            api_base: API基础URL（用于智谱AI、OpenAI等）
            model: 模型名称（如"claude-sonnet-4-20250514"、"glm-4-flash"等）
            provider: LLM提供商 ("anthropic", "zhipu", "openai")
            knowledge_base: RAG知识库实例（LicenseKnowledgeBase），为None则不使用RAG增强
        """
        self.provider = provider
        self.api_base = api_base
        self.model = model
        self.knowledge_base = knowledge_base

        if provider == "anthropic":
            if api_key is None:
                import os
                api_key = os.environ.get("ANTHROPIC_API_KEY")
            self.client = anthropic.Anthropic(api_key=api_key)
            if self.model is None:
                self.model = "claude-sonnet-4-20250514"

        elif provider in ["zhipu", "openai"]:
            if api_key is None:
                import os
                if provider == "zhipu":
                    api_key = os.environ.get("ZHIPU_API_KEY")
                    if self.api_base is None:
                        self.api_base = "https://open.bigmodel.cn/api/paas/v4"
                else:
                    api_key = os.environ.get("OPENAI_API_KEY")

            self.client = OpenAI(
                api_key=api_key,
                base_url=self.api_base
            )

            if self.model is None:
                if provider == "zhipu":
                    self.model = "glm-4-flash"
                else:
                    self.model = "gpt-3.5-turbo"

        else:
            raise ValueError(f"不支持的provider: {provider}。支持的值: anthropic, zhipu, openai")

        # 可用工具列表（用于生成规则时参考）
        self.available_tools = [
            {
                "name": "check_license_file",
                "description": "检查项目根目录的LICENSE文件并识别许可证类型",
                "parameters": {"type": "object", "properties": {}}
            },
            {
                "name": "check_source_file_headers",
                "description": "检查源文件头部的版权和许可证声明",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "max_files": {
                            "type": "integer",
                            "description": "最大检查文件数"
                        }
                    }
                }
            },
            {
                "name": "check_binary_files",
                "description": "检测项目中是否存在二进制文件分发",
                "parameters": {"type": "object", "properties": {}}
            },
            {
                "name": "check_git_info",
                "description": "检查Git仓库信息（公开性、历史记录等）",
                "parameters": {"type": "object", "properties": {}}
            },
            {
                "name": "check_dependencies",
                "description": "检查项目的依赖包管理文件和声明的依赖",
                "parameters": {"type": "object", "properties": {}}
            },
            {
                "name": "check_eula",
                "description": "检查是否存在EULA或用户协议文件",
                "parameters": {"type": "object", "properties": {}}
            },
            {
                "name": "check_ui_notices",
                "description": "检查交互式界面是否显示法律通知",
                "parameters": {"type": "object", "properties": {}}
            },
            {
                "name": "check_readme_license",
                "description": "检查README文件中的许可证声明",
                "parameters": {"type": "object", "properties": {}}
            },
            {
                "name": "search_keyword",
                "description": "在项目中搜索特定关键词",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "keyword": {"type": "string"},
                        "file_pattern": {"type": "string"}
                    }
                }
            },
            {
                "name": "read_file",
                "description": "读取指定文件的内容",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "file_path": {"type": "string"}
                    }
                }
            }
        ]

    def generate_rules_from_license(
        self,
        license_text: str,
        license_name: str,
        license_id: Optional[str] = None,
        force_regenerate: bool = False,
        cache_dir: Optional[str] = None
    ) -> Dict:
        """
        从许可证文本生成规则库

        [STAR] 添加缓存机制：如果规则文件已存在，直接加载而不调用LLM

        Args:
            license_text: 许可证文本内容
            license_name: 许可证名称（如"GPL-3.0"）
            license_id: 许可证ID（如"GPL-3.0"，如果为None则使用license_name）
            force_regenerate: 是否强制重新生成（忽略缓存）
            cache_dir: 缓存目录（默认为当前目录）

        Returns:
            规则库字典，包含场景、侵权行为、证据定义
        """
        if license_id is None:
            license_id = license_name

        # 确定缓存目录
        if cache_dir is None:
            cache_dir = Path(".")
        else:
            cache_dir = Path(cache_dir)

        # 确定规则文件路径
        output_file = cache_dir / f"rules_generated_{license_id.replace('.', '_')}.json"

        # [STAR] 检查缓存：如果规则文件已存在且不强制重新生成，直接加载
        if not force_regenerate and output_file.exists():
            print(f"\n{'='*70}")
            print(f"[CACHE] 发现已存在的规则库: {output_file}")
            print(f"[CACHE] 加载缓存规则，跳过LLM调用...")
            print('='*70)

            try:
                with open(output_file, 'r', encoding='utf-8') as f:
                    rules = json.load(f)

                # 验证缓存规则的基本完整性
                if self._validate_cached_rules(rules, license_name, license_id):
                    print(f"[OK] 缓存规则加载成功")
                    self._print_rules_summary(rules)
                    return rules
                else:
                    print(f"[WARNING] 缓存规则验证失败，将重新生成...")
            except Exception as e:
                print(f"[WARNING] 加载缓存规则失败: {e}")
                print(f"[INFO] 将重新生成规则库...")

        # 缓存未命中或强制重新生成，调用LLM生成规则
        print(f"\n{'='*70}")
        print(f"[RULE GEN] 开始从 {license_name} 生成规则库")
        print('='*70)

        # 构建Few-shot示例
        few_shot_examples = self._build_few_shot_examples()

        # 构建Prompt
        prompt = self._build_generation_prompt(
            license_text,
            license_name,
            license_id,
            few_shot_examples
        )

        # 调用LLM生成规则
        print(f"[LLM] 调用 {self.provider.upper()} API生成规则...")

        if self.provider == "anthropic":
            response = self.client.messages.create(
                model=self.model,
                max_tokens=8192,
                temperature=0,
                messages=[{
                    "role": "user",
                    "content": prompt
                }]
            )
            response_text = response.content[0].text

        elif self.provider in ["zhipu", "openai"]:
            response = self.client.chat.completions.create(
                model=self.model,
                messages=[{
                    "role": "user",
                    "content": prompt
                }],
                temperature=0,
                max_tokens=8192
            )
            response_text = response.choices[0].message.content

        else:
            raise ValueError(f"不支持的provider: {self.provider}")

        # 提取JSON
        rules = self._extract_json_from_response(response_text)

        # 验证规则完整性
        rules = self._validate_and_fix_rules(rules, license_name, license_id)

        # 保存规则（使用已定义的output_file路径）
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(rules, f, indent=2, ensure_ascii=False)

        print(f"[OK] 规则库已保存到: {output_file}")

        # 打印摘要
        self._print_rules_summary(rules)

        return rules

    def _build_few_shot_examples(self) -> str:
        """构建Few-shot示例，帮助LLM理解分析过程和输出格式"""
        return """
## 格式示例（仅展示输出结构，内容需要你根据许可证文本自行推导）

**以下是一个输出格式的示例。场景、义务、侵权行为的具体内容仅为演示，你必须基于待分析的许可证文本自行推导，不要照搬。**

**示例的分析过程（你不需要输出过程）：**

假设分析某许可证后提取的义务包括：
- 某Section: 保留版权声明
- 某Section: 分发时提供源代码
- 某Section: 修改后标注修改内容

场景-义务映射结果：
- 源代码片段复制 → 涉及 保留版权声明, 修改后标注修改内容
- 依赖库引入 → 涉及 保留版权声明, 分发时提供源代码
- 二进制分发 → 涉及 分发时提供源代码

**最终JSON输出格式：**

```json
{
  "license_metadata": {
    "id": "GPL-3.0",
    "name": "GNU General Public License v3.0",
    "url": "https://www.gnu.org/licenses/gpl-3.0.html"
  },
  "reuse_scenarios": [
    {
      "scenario_id": "SCENARIO_SOURCE_COPY",
      "name": "源代码片段复制",
      "description": "项目复用了外部项目的源代码片段或模块",
      "priority": 1,
      "scenario_verification": {
        "combination_rule": "OR",
        "checks": [
          {
            "check_id": "SCHECK_SOURCE_EXTERNAL_COPYRIGHT",
            "name": "检测到外部版权声明",
            "tool_to_use": "check_source_file_headers",
            "expected_result": "has_external_copyrights",
            "weight": 0.9
          },
          {
            "check_id": "SCHECK_SOURCE_HIGH_MISSING_RATIO",
            "name": "高比例文件缺少版权声明",
            "tool_to_use": "check_source_file_headers",
            "expected_result": "high_missing_copyright_ratio",
            "weight": 0.7
          }
        ]
      }
    },
    {
      "scenario_id": "SCENARIO_DEPENDENCY",
      "name": "依赖库引入",
      "description": "项目通过包管理器引入了外部第三方依赖库",
      "priority": 2,
      "scenario_verification": {
        "combination_rule": "AND",
        "checks": [
          {
            "check_id": "SCHECK_DEP_HAS_DEPENDENCIES",
            "name": "项目存在依赖包",
            "tool_to_use": "check_dependencies",
            "expected_result": "has_dependencies",
            "weight": 1.0
          }
        ]
      }
    },
    {
      "scenario_id": "SCENARIO_BINARY_DISTRIB",
      "name": "二进制分发",
      "description": "项目以编译后的二进制形式分发软件",
      "priority": 3,
      "scenario_verification": {
        "combination_rule": "AND",
        "checks": [
          {
            "check_id": "SCHECK_BINARY_EXISTS",
            "name": "检测到二进制文件",
            "tool_to_use": "check_binary_files",
            "expected_result": "found_binary_files",
            "weight": 1.0
          }
        ]
      }
    }
  ],
  "infringements": [
    {
      "infringement_id": "INFRING_MISSING_COPYRIGHT_NOTICE",
      "name": "未保留版权声明",
      "legal_basis": "Section 4",
      "description": "在源代码片段复制场景下，项目未保留原始代码中的版权声明和许可声明",
      "applicable_scenarios": ["SCENARIO_SOURCE_COPY"],
      "severity": "high",
      "threshold": 0.6,
      "combination_rule": "WEIGHTED_SUM",
      "evidences_required": [
        {
          "evidence_id": "EVID_MISSING_LICENSE_FILE",
          "name": "LICENSE文件缺失或未包含许可证声明",
          "description": "项目根目录缺少LICENSE文件或内容不包含相应许可证声明",
          "tool_to_use": "check_license_file",
          "expected_result": "no_license_or_incomplete",
          "weight": 0.8,
          "required": true
        },
        {
          "evidence_id": "EVID_MISSING_COPYRIGHT_HEADERS",
          "name": "源文件缺少版权声明",
          "description": "源文件头部缺少版权声明",
          "tool_to_use": "check_source_file_headers",
          "expected_result": "missing_copyright",
          "weight": 0.6,
          "required": false
        }
      ]
    },
    {
      "infringement_id": "INFRING_DEPENDENCY_NO_LICENSE",
      "name": "依赖库未声明许可证",
      "legal_basis": "Section 4",
      "description": "在依赖库引入场景下，项目未附带许可证副本或未声明依赖的许可证信息",
      "applicable_scenarios": ["SCENARIO_DEPENDENCY"],
      "severity": "medium",
      "threshold": 0.5,
      "combination_rule": "WEIGHTED_SUM",
      "gate_checks": [
        {
          "gate_id": "GATE_HAS_COPYLEFT_DEP",
          "name": "存在copyleft依赖",
          "description": "依赖中必须存在copyleft许可证的组件，此侵权行为才可能成立",
          "tool_to_use": "check_dependencies",
          "expected_result": "has_copyleft_dependency",
          "fail_action": "skip"
        }
      ],
      "evidences_required": [
        {
          "evidence_id": "EVID_NO_LICENSE_DECLARATION",
          "name": "未声明许可证",
          "description": "项目文档中未声明依赖的许可证信息",
          "tool_to_use": "check_readme_license",
          "expected_result": "no_license_section",
          "weight": 0.7,
          "required": true
        }
      ]
    },
    {
      "infringement_id": "INFRING_NO_SOURCE_BINARY",
      "name": "二进制分发未提供源代码",
      "legal_basis": "Section 6",
      "description": "在二进制分发场景下，项目未提供对应的完整源代码或获取源代码的书面要约",
      "applicable_scenarios": ["SCENARIO_BINARY_DISTRIB"],
      "severity": "high",
      "threshold": 0.7,
      "combination_rule": "AND",
      "gate_checks": [
        {
          "gate_id": "GATE_HAS_BINARIES",
          "name": "存在二进制分发",
          "description": "项目必须包含编译后的二进制文件，此侵权行为才可能成立",
          "tool_to_use": "check_binary_files",
          "expected_result": "found_binary_files",
          "fail_action": "skip"
        }
      ],
      "evidences_required": [
        {
          "evidence_id": "EVID_NO_SOURCE_PROVIDED",
          "name": "未提供源代码",
          "description": "项目未公开提供对应源代码",
          "tool_to_use": "check_git_info",
          "expected_result": "no_public_source_repo",
          "weight": 1.0,
          "required": true
        }
      ]
    }
  ],
  "legal_obligations": [
    {
      "obligation_id": "OBLIGATION_LICENSE_COPY",
      "article": "Section 4",
      "description": "分发时必须附带完整的许可证协议副本",
      "trigger_condition": "分发时",
      "evidence_to_check": "check_license_file",
      "compliance_criteria": "项目根目录存在完整的LICENSE文件"
    },
    {
      "obligation_id": "OBLIGATION_COPYRIGHT_NOTICE",
      "article": "Section 4",
      "description": "必须保留代码中原有的所有版权声明",
      "trigger_condition": "始终",
      "evidence_to_check": "check_source_file_headers",
      "compliance_criteria": "源文件头部保留原有版权声明"
    },
    {
      "obligation_id": "OBLIGATION_SOURCE_PROVIDE",
      "article": "Section 6",
      "description": "分发二进制时必须提供对应的完整源代码或书面要约",
      "trigger_condition": "分发二进制时",
      "evidence_to_check": "check_binary_files",
      "compliance_criteria": "二进制分发时同时提供源代码获取途径"
    },
    {
      "obligation_id": "OBLIGATION_MODIFICATION_NOTICE",
      "article": "Section 5a",
      "description": "修改后的文件必须标注修改内容和日期",
      "trigger_condition": "修改后分发时",
      "evidence_to_check": "check_source_file_headers",
      "compliance_criteria": "修改的源文件头部包含修改声明"
    },
    {
      "obligation_id": "OBLIGATION_DERIVATIVE_GPL",
      "article": "Section 5c",
      "description": "衍生作品整体必须以相同许可证发布",
      "trigger_condition": "分发衍生作品时",
      "evidence_to_check": "check_license_file",
      "compliance_criteria": "项目整体使用相同许可证"
    }
  ]
}
```
"""

    def _build_generation_prompt(
        self,
        license_text: str,
        license_name: str,
        license_id: str,
        few_shot_examples: str
    ) -> str:
        """构建生成规则的Prompt"""
        # 格式化可用工具列表
        tools_list = "\n".join([
            f"- {tool['name']}: {tool['description']}"
            for tool in self.available_tools
        ])

        # RAG 知识检索
        rag_knowledge = ""
        if self.knowledge_base:
            rag_knowledge = self._retrieve_rag_knowledge(license_text, license_name)

        prompt = f"""
你是一个开源许可证法律专家。你的任务：分析许可证文本，按照指定的分析步骤，生成用于自动化侵权检测的结构化规则库。

## 背景

存在一个待检测的项目，我们需要检测：**该项目在不同的代码复用场景下，是否切实履行了 {license_name} 所要求的各项义务。**

## 核心视角（务必理解）

生成规则库时，需要区分三个层次：

- **代码复用场景**（reuse_scenarios）：描述代码复用的方式，是中性的、与具体许可证无关的。
  例如"源代码片段复制"、"依赖库引入"、"二进制分发"。
  场景描述中**不应出现特定许可证名称**，不要写成"复制了GPL-3.0的源代码"，而应该是"复用了外部源代码片段"。

- **许可证义务**（legal_obligations）：从 {license_name} 文本中提取的义务要求。
  这些义务是 {license_name} 独有的，必须严格从文本推导，不要套用其他许可证的义务。

- **侵权行为**（infringements）：在某个代码复用场景下，项目可能未能履行 {license_name} 规定的义务。
  侵权行为是场景和义务的交叉点，每条的描述应明确："在XX场景下，若涉及受{license_name}约束的代码，项目未履行YY义务"。

简单说：
- 场景回答"代码是怎么复用的"（中性描述）
- 义务回答"{license_name}要求做什么"（从文本提取）
- 侵权行为回答"在某种复用方式下，项目可能违反了{license_name}的哪条义务"（场景与义务的交叉）

## 分析步骤（严格按顺序执行，不需要输出步骤1-3的过程，只输出最终的JSON）

### Step 1: 识别代码复用场景

阅读许可证文本，判断哪些代码复用场景可能涉及该许可证的义务。以下为常见场景参考（非穷举，可根据许可证特点增删）：

- **二进制分发**：将编译后的二进制文件分发给他人的场景
- **依赖库引入**：通过包管理器引入外部第三方库
- **源代码片段复制**：直接复制外部源代码到项目中
- **静态链接**：将外部代码静态链接到项目中
- **动态链接**：动态链接外部的共享库
- **衍生作品**：基于外部代码创建修改版本或衍生作品

请根据许可证的实际特点，筛选出与之相关的场景，也可以补充上述列表未涵盖的场景。
**注意**：场景名称和描述必须是中性的，不绑定特定许可证。

### Step 2: 提取许可证义务

**这一步至关重要。** 请仔细阅读许可证文本的每一条条款，完整提取该许可证要求持有者必须履行的所有义务。

对于每条义务，你需要明确：
- 该义务出自许可证的哪一条款（Section/Article编号）
- 义务的具体内容是什么
- 在什么条件下触发该义务（例如：仅在分发时触发？仅在修改后触发？始终触发？）

不同许可证的义务差异很大：
- GPL/AGPL 系：开源衍生作品、提供源代码、保留版权声明、传递许可证、标注修改等
- MIT/BSD 系：仅需保留版权声明和许可证声明
- Apache 系：保留版权声明、保留NOTICE文件、标注修改、专利授权等
- 请严格依据文本内容提取，不要套用其他许可证的义务

### Step 3: 建立场景-义务映射

对 Step 1 中识别的每个复用场景，逐一分析：
- 在该场景下，项目需要履行 Step 2 中的哪些义务？
- 项目在该场景下，可能违反（未履行）哪些义务？

这构成了规则库的核心：每个（场景，可能违反的义务）对，就是一条需要检测的侵权行为。

### Step 4: 生成结构化规则库

基于 Step 3 的映射关系，生成JSON格式的规则库。结构如下：

```json
{{
  "license_metadata": {{...}},
  "reuse_scenarios": [...],
  "infringements": [...],
  "legal_obligations": [...]
}}
```

### 各字段说明

**license_metadata**:
- id: 许可证ID
- name: 许可证全名
- url: 许可证官方URL

**reuse_scenarios**（Step 1的结果）:
- scenario_id, name, description, priority
- scenario_verification: 该场景是否成立的验证条件（必须有tool支撑）
  - combination_rule: 多个check之间的组合规则（AND/OR/OR_ANY）
  - checks: 验证条件列表，每项包含 check_id, name, tool_to_use（从可用工具选择）, expected_result, weight
  - 只有通过验证的场景才进入后续侵权检测

**infringements**（Step 3的映射结果，每条=一个"场景+可能违反的义务"对）:
- infringement_id, name, legal_basis（具体条款号）, description（说明在什么场景下违反了什么义务）
- applicable_scenarios: 引用上面的scenario_id
- severity, threshold(0.0-1.0), combination_rule(AND/OR/WEIGHTED_SUM)
- gate_checks: 【必填】前提条件检查列表（在收集evidences_required之前必须先通过这些检查）
  每项包含: gate_id, name, description, tool_to_use（从可用工具选择）, expected_result, fail_action("skip")
  如果gate_checks全部通过，才继续检查evidences_required中的证据；否则跳过该侵权行为
  【重要】每条侵权行为都必须有gate_checks，即使是空列表也表示"无前提条件"。典型用法：
  "未提供源代码"的前提是"存在二进制分发"→gate_checks检测是否有二进制文件
  "依赖库未声明许可证"的前提是"存在copyleft依赖"→gate_checks检测是否有copyleft依赖
- evidences_required: evidence_id, name, description, tool_to_use（从可用工具选择）, expected_result, weight, required

**legal_obligations**（Step 2的结果，该许可证的完整义务清单）:
- obligation_id, article（条款号）, description, trigger_condition（触发条件：如"分发时""修改后分发时""始终"）, evidence_to_check, compliance_criteria

## 可用检测工具

{tools_list}

{rag_knowledge}

## 注意事项

1. **义务必须从文本提取**：不要预设义务内容，严格基于许可证文本分析
2. **场景描述必须中性**：reuse_scenarios的name和description不包含特定许可证名称，描述通用的代码复用模式
3. **侵权行为描述视角正确**：infringements的description不应写成"项目未保留原GPL代码中的版权声明"，而应写成"项目未保留原始版权声明"（不预设被复用代码一定是该许可证的）。evidences的description同理，不应写成"缺少GPL声明"，而应写"缺少许可证声明"或"未附带许可证副本"。具体是哪个许可证的义务，由legal_basis字段指明，不需要在描述文本中重复
4. **场景-义务映射要有逻辑**：每条侵权行为必须明确"在什么场景下违反了什么义务"
5. **法律依据精确**：legal_basis和article必须指向许可证的具体条款
6. **只使用可用工具**：evidences_required和scenario_verification.checks中的tool_to_use必须从上面的工具列表中选择
7. **证据可验证**：每条证据必须能通过工具实际检测
8. **场景必须有验证手段**：每个reuse_scenarios必须包含scenario_verification，用工具检查来确认该场景是否成立。只有通过验证的场景才进入侵权检测，未通过验证的场景应跳过
9. **不要照搬示例内容**：以下示例仅展示JSON输出格式和分析过程的结构，具体场景、义务、侵权行为必须基于当前分析的许可证文本自行推导
10. **【必填】侵权行为必须包含gate_checks字段**：每条infringements中必须包含gate_checks数组（即使是空数组[]也要显式写出）。gate_checks定义该侵权行为成立的前提条件。例如"未提供源代码"的前提是"存在二进制分发"。如果前提不成立，该侵权行为应被跳过。如果某侵权行为无前提条件，写"gate_checks": []。如果缺少gate_checks字段，输出将无法通过验证。
11. **【关键】scenario_verification只验证场景是否发生，不验证侵权前提**：scenario_verification的作用是确认"该代码复用场景在项目中是否真实存在"（如：是否引入了依赖包、是否存在二进制文件）。不要在scenario_verification中检查"是否存在某种特定许可证的依赖"——这属于侵权行为的前提条件，应放在gate_checks中。错误做法：在"依赖库引入"场景的verification中要求"存在GPL许可证的依赖"→导致没有GPL依赖的项目整个场景被跳过。正确做法：verification只检查"存在依赖包"，"是否存在copyleft依赖"放到gate_checks中。

{few_shot_examples}

现在，请分析以下许可证并生成规则库JSON：

许可证名称：{license_name}
许可证ID：{license_id}

```
{license_text[:5000]}
```
（文本已截断，请结合文本内容和该许可证的通用知识进行分析）
"""
        return prompt

    def _retrieve_rag_knowledge(self, license_text: str, license_name: str) -> str:
        """从RAG知识库检索与当前许可证相关的权威知识"""
        if not self.knowledge_base:
            return ""

        try:
            # 用许可证名称和文本片段作为查询
            query = f"{license_name} 许可证合规义务要求"
            results = self.knowledge_base.retrieve(
                query=query,
                license_type=license_name,
                top_k=10
            )

            # 再用许可证原文检索一次，补充更多相关内容
            if license_text:
                text_query = license_text[:500]
                results2 = self.knowledge_base.retrieve(
                    query=text_query,
                    license_type=license_name,
                    top_k=5
                )
                # 去重合并
                seen = set()
                for r in results:
                    seen.add(r["content"][:80])
                for r in results2:
                    if r["content"][:80] not in seen:
                        results.append(r)

            if not results:
                return ""

            formatted = self.knowledge_base.format_for_prompt(results)
            return f"""## 权威知识参考（RAG检索结果）

以下是来自许可证合规知识库的权威资料，请在生成规则时参考这些内容，确保义务提取的准确性和完整性：

{formatted}

**注意**：以上知识仅供参考，帮助你理解许可证的法律要求。最终规则必须基于许可证原文文本生成，知识库内容作为补充验证。"""

        except Exception as e:
            print(f"[RAG] 知识检索失败: {e}")
            return ""

    def _extract_json_from_response(self, response_text: str) -> Dict:
        """从LLM响应中提取JSON"""
        # 尝试直接解析
        try:
            return json.loads(response_text)
        except json.JSONDecodeError:
            pass

        # 尝试提取```json...```代码块
        json_match = re.search(r'```json\s*(.+?)\s*```', response_text, re.DOTALL)
        if json_match:
            try:
                return json.loads(json_match.group(1))
            except json.JSONDecodeError:
                pass

        # 尝试提取```...```代码块
        json_match = re.search(r'```\s*(.+?)\s*```', response_text, re.DOTALL)
        if json_match:
            try:
                return json.loads(json_match.group(1))
            except json.JSONDecodeError:
                pass

        # 尝试查找第一个{...}对象
        json_match = re.search(r'\{.+}', response_text, re.DOTALL)
        if json_match:
            try:
                return json.loads(json_match.group(0))
            except json.JSONDecodeError:
                pass

        raise ValueError(f"无法从响应中提取JSON: {response_text[:500]}...")

    def _validate_cached_rules(
        self,
        rules: Dict,
        license_name: str,
        license_id: str
    ) -> bool:
        """
        验证缓存规则的基本完整性和一致性

        [STAR] 新增方法：用于验证从缓存加载的规则是否有效

        Args:
            rules: 规则库字典
            license_name: 预期的许可证名称
            license_id: 预期的许可证ID

        Returns:
            bool: 规则是否有效
        """
        # 检查必需的顶级字段
        required_fields = ["license_metadata", "reuse_scenarios", "infringements"]
        for field in required_fields:
            if field not in rules:
                print(f"[VALIDATE] 缺少必需字段: {field}")
                return False

        # 检查许可证元数据一致性
        metadata = rules.get("license_metadata", {})
        cached_id = metadata.get("id", "")
        cached_name = metadata.get("name", "")

        # 检查许可证ID是否匹配
        if cached_id and cached_id != license_id:
            print(f"[VALIDATE] 许可证ID不匹配: 缓存={cached_id}, 期望={license_id}")
            return False

        # 检查许可证名称是否相似（智能匹配）
        # [OPTIMIZE] 改进许可证名称匹配逻辑，支持常见的别名映射
        license_aliases = {
            "GPL-3.0": ["GNU General Public License", "GPL v3", "GPLv3", "GNU GPL v3"],
            "GPL-2.0": ["GNU General Public License", "GPL v2", "GPLv2", "GNU GPL v2"],
            "MIT": ["MIT License", "MIT License"],
            "Apache-2.0": ["Apache License", "Apache License 2.0"],
            "LGPL-3.0": ["GNU Lesser General Public License", "LGPL v3", "LGPLv3"],
            "LGPL-2.1": ["GNU Lesser General Public License", "LGPL v2.1", "LGPLv2.1"],
            "BSD": ["BSD License", "BSD License"],
        }

        # 检查是否匹配或别名
        is_name_match = True
        if cached_name and license_name not in cached_name:
            # 检查是否是已知的别名
            aliases = license_aliases.get(license_name, [])
            is_alias_match = any(alias in cached_name or cached_name in alias for alias in aliases)

            if not is_alias_match:
                # 只有真正不匹配时才显示警告
                is_name_match = False
                print(f"[VALIDATE] 许可证名称不匹配: 缓存={cached_name}, 期望={license_name}")
            # 如果是别名匹配，就不显示警告了

        # 检查是否有实际内容
        if len(rules.get("reuse_scenarios", [])) == 0:
            print(f"[VALIDATE] 场景列表为空")
            return False

        if len(rules.get("infringements", [])) == 0:
            print(f"[VALIDATE] 侵权行为列表为空")
            return False

        # [OPTIMIZE] 简化验证输出为一行
        print(f"[OK] 缓存规则验证通过: {cached_name} ({len(rules['reuse_scenarios'])}个场景, {len(rules['infringements'])}个侵权行为)")

        return True

    def _validate_and_fix_rules(
        self,
        rules: Dict,
        license_name: str,
        license_id: str
    ) -> Dict:
        """验证并修复规则库"""
        print(f"\n[VALIDATE] 验证规则库完整性...")

        # 确保必需字段存在
        if "license_metadata" not in rules:
            rules["license_metadata"] = {}
        if "reuse_scenarios" not in rules:
            rules["reuse_scenarios"] = []
        if "infringements" not in rules:
            rules["infringements"] = []
        if "legal_obligations" not in rules:
            rules["legal_obligations"] = []

        # 修复元数据
        metadata = rules["license_metadata"]
        if "id" not in metadata:
            metadata["id"] = license_id
        if "name" not in metadata:
            metadata["name"] = license_name

        # 验证场景
        for i, scenario in enumerate(rules["reuse_scenarios"]):
            if "scenario_id" not in scenario:
                scenario["scenario_id"] = f"SCENARIO_{i+1:02d}"
            if "priority" not in scenario:
                scenario["priority"] = i + 1

        # 验证侵权行为
        for i, infringement in enumerate(rules["infringements"]):
            if "infringement_id" not in infringement:
                infringement["infringement_id"] = f"INFRING_{i+1:02d}"
            if "severity" not in infringement:
                infringement["severity"] = "medium"
            if "threshold" not in infringement:
                infringement["threshold"] = 0.7
            if "combination_rule" not in infringement:
                infringement["combination_rule"] = "WEIGHTED_SUM"
            if "gate_checks" not in infringement:
                # LLM未生成gate_checks，尝试从evidences_required中推断
                inferred_gates = self._infer_gate_checks(infringement)
                if inferred_gates:
                    print(f"  [AUTO-GATE] 为 {infringement['infringement_id']} 自动推断 {len(inferred_gates)} 个gate_checks")
                    infringement["gate_checks"] = inferred_gates
                else:
                    infringement["gate_checks"] = []
            if "evidences_required" not in infringement:
                infringement["evidences_required"] = []

            # 验证证据
            for j, evidence in enumerate(infringement["evidences_required"]):
                if "evidence_id" not in evidence:
                    evidence["evidence_id"] = f"EVID_{i+1:02d}_{j+1:02d}"
                if "weight" not in evidence:
                    evidence["weight"] = 1.0
                if "required" not in evidence:
                    evidence["required"] = False

        print(f"[OK] 规则库验证通过")
        print(f"  - 场景数量: {len(rules['reuse_scenarios'])}")
        print(f"  - 侵权行为: {len(rules['infringements'])}")
        print(f"  - 法律义务: {len(rules['legal_obligations'])}")

        return rules

    def _infer_gate_checks(self, infringement: Dict) -> List[Dict]:
        """
        当LLM未生成gate_checks时，根据侵权行为的特征自动推断前提条件。
        策略：检查 evidences_required 中是否存在"存在性"证据（即检测某物是否存在），
        将其提升为 gate_checks，使其成为前提条件而非证据。
        """
        evidences = infringement.get("evidences_required", [])
        infr_id = infringement.get("infringement_id", "")
        infr_name = infringement.get("name", "")

        gates = []
        # 规则1: 如果侵权行为涉及"二进制分发"或"源代码提供"，前提是存在二进制文件
        binary_keywords = ["二进制", "binary", "Binary", "BINARY", "编译后"]
        source_prov_keywords = ["源代码", "source", "Source", "SOURCE", "提供源代码"]
        infr_id_upper = infr_id.upper()
        is_binary_related = any(kw in infr_name or kw in infr_id or kw.upper() in infr_id_upper for kw in binary_keywords)
        is_source_prov = any(kw in infr_name or kw in infr_id or kw.upper() in infr_id_upper for kw in source_prov_keywords)

        if is_binary_related or is_source_prov:
            gates.append({
                "gate_id": "GATE_HAS_BINARIES",
                "name": "存在二进制分发",
                "description": "项目必须包含编译后的二进制文件，此侵权行为才可能成立",
                "tool_to_use": "check_binary_files",
                "expected_result": "found_binary_files",
                "fail_action": "skip"
            })

        # 规则2: 如果侵权行为涉及"依赖库"，前提是存在copyleft依赖
        dep_keywords = ["依赖", "dependency", "Dependency", "DEPENDENCY", "库引入"]
        is_dep_related = any(kw in infr_name or kw in infr_id or kw.upper() in infr_id_upper for kw in dep_keywords)

        if is_dep_related:
            gates.append({
                "gate_id": "GATE_HAS_COPYLEFT_DEP",
                "name": "存在copyleft依赖",
                "description": "依赖中必须存在copyleft许可证的组件，此侵权行为才可能成立",
                "tool_to_use": "check_dependencies",
                "expected_result": "has_copyleft_dependency",
                "fail_action": "skip"
            })

        return gates

    def _print_rules_summary(self, rules: Dict):
        """打印规则摘要"""
        print(f"\n{'='*70}")
        print(f"[SUMMARY] 规则库摘要")
        print('='*70)

        metadata = rules.get("license_metadata", {})
        print(f"\n许可证: {metadata.get('name', 'Unknown')} ({metadata.get('id', 'Unknown')})")

        scenarios = rules.get("reuse_scenarios", [])
        print(f"\n场景 ({len(scenarios)}个):")
        for scenario in scenarios:
            print(f"  - [{scenario.get('scenario_id', '?')}] {scenario.get('name', 'Unknown')}")
            print(f"    {scenario.get('description', '')[:80]}...")

        infringements = rules.get("infringements", [])
        print(f"\n侵权行为 ({len(infringements)}个):")
        for infr in infringements:
            print(f"  - [{infr.get('infringement_id', '?')}] {infr.get('name', 'Unknown')}")
            print(f"    适用场景: {', '.join(infr.get('applicable_scenarios', []))}")
            print(f"    严重程度: {infr.get('severity', 'unknown')}")

        obligations = rules.get("legal_obligations", [])
        print(f"\n法律义务 ({len(obligations)}个):")
        for obl in obligations:
            print(f"  - [{obl.get('obligation_id', '?')}] {obl.get('article', '?')}")
            print(f"    {obl.get('description', '')[:80]}...")

        print(f"\n{'='*70}\n")


def test_generate_gpl_rules(force_regenerate: bool = False):
    """
    测试：从GPL-3.0文本生成规则

    [STAR] 添加 force_regenerate 参数，演示缓存机制

    Args:
        force_regenerate: 是否强制重新生成（默认False，使用缓存）
    """
    # 读取GPL-3.0许可证文本
    gpl_license_path = Path("E:/BiShe/comfyui-online-serverless-master/LICENSE")

    if not gpl_license_path.exists():
        print(f"[ERROR] GPL许可证文件不存在: {gpl_license_path}")
        return

    gpl_text = gpl_license_path.read_text(encoding="utf-8", errors="ignore")

    # 生成规则
    generator = LicenseRuleGenerator()

    if force_regenerate:
        print("\n[INFO] 强制重新生成模式：将忽略缓存并调用LLM\n")

    rules = generator.generate_rules_from_license(
        license_text=gpl_text,
        license_name="GPL-3.0",
        license_id="GPL-3.0",
        force_regenerate=force_regenerate  # 使用缓存机制
    )

    return rules


if __name__ == "__main__":
    import sys

    # 检查命令行参数
    force_regenerate = "--force" in sys.argv or "-f" in sys.argv

    if force_regenerate:
        print("[INFO] 强制重新生成模式")
    else:
        print("[INFO] 智能缓存模式（如果规则已存在，将使用缓存）")

    test_generate_gpl_rules(force_regenerate=force_regenerate)
