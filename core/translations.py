"""
中英文对照表
Translations for License Infringement Detection System
"""

# 侵权状态
INFRIEMENT_STATUS = {
    "confirmed": "确认侵权",
    "likely": "可能侵权",
    "unlikely": "不太可能",
    "insufficient": "证据不足",
    "unknown": "未知"
}

# 严重程度
SEVERITY = {
    "high": "高",
    "medium": "中",
    "low": "低",
    "unknown": "未知"
}

# 代码复用场景
SCENARIOS = {
    "Dependency Library/Component Reuse": "依赖库/组件复用",
    "Source Code Snippet/Algorithm Reuse": "源代码片段/算法复用",
    "Binary Distribution/Static Linking": "二进制分发/静态链接",
    "Modified Library Distribution": "修改后的库分发",
    "Cloud Service/SaaS": "云服务/SaaS",
    "Internal Use/Enterprise Deployment": "内部使用/企业部署",
    "Derivative Work Creation": "衍生作品创作",
    "Code Integration/Embedding": "代码集成/嵌入"
}

# GPL 侵权行为
GPL_INFRINGEMENTS = {
    "GPLINFRINGEMENT_01": "未以等效许可证开源",
    "GPLINFRINGEMENT_02": "未提供相应的源代码",
    "GPLINFRINGEMENT_03": "缺失或篡改版权/许可证声明",
    "GPLINFRINGEMENT_04": "未标记修改",
    "GPLINFRINGEMENT_05": "相应的源代码不完整",
    "GPLINFRINGEMENT_07": "施加进一步限制（EULA/合同冲突）",
    "GPLINFRINGEMENT_08": "交互界面未显示法律声明"
}

# 证据名称
GPL_EVIDENCES = {
    "GPLEVIDENCE_01": "项目许可证声明不匹配",
    "GPLEVIDENCE_01B": "使用了GPL依赖库",
    "GPLEVIDENCE_02": "存在二进制分发",
    "GPLEVIDENCE_02B": "源代码无法访问",
    "GPLEVIDENCE_03": "源文件缺失版权声明",
    "GPLEVIDENCE_04": "未标记修改",
    "GPLEVIDENCE_05": "构建脚本缺失（不可重现构建）",
    "GPLEVIDENCE_07": "EULA包含冲突条款",
    "GPLEVIDENCE_08": "缺失运行时法律声明"
}

# 通用术语
COMMON_TERMS = {
    "License Type": "许可证类型",
    "Infringement Detection Results": "侵权检测结果",
    "Confirmed Infringements": "确认侵权",
    "Likely Infringements": "可能侵权",
    "Total Checked": "总计检查",
    "Basic Information": "基本信息",
    "Scenarios Detected": "检测到的场景",
    "Project Name": "项目名称",
    "Conclusion": "结论",
    "Recommendations": "建议",
    "Potential license infringement risks detected": "发现潜在许可证侵权风险",
    "No obvious license infringement detected": "未发现明显的许可证侵权",
    "evidence": "证据",
    "confidence": "置信度",
    "severity": "严重程度"
}


def translate(key, default=None):
    """翻译单个词条"""
    if default is None:
        default = key

    # 按优先级查找
    maps = [COMMON_TERMS, INFRIEMENT_STATUS, SEVERITY, SCENARIOS,
            GPL_INFRINGEMENTS, GPL_EVIDENCES]

    for map_dict in maps:
        if key in map_dict:
            return map_dict[key]

    return default


def translate_status(status):
    """翻译侵权状态"""
    return INFRIEMENT_STATUS.get(status, status)


def translate_severity(severity):
    """翻译严重程度"""
    return SEVERITY.get(severity, severity)


def translate_infringement_name(infringement_id):
    """翻译侵权行为名称"""
    return GPL_INFRINGEMENTS.get(infringement_id, infringement_id)


def translate_evidence_name(evidence_id):
    """翻译证据名称"""
    return GPL_EVIDENCES.get(evidence_id, evidence_id)


def translate_scenario(scenario_name):
    """翻译场景名称"""
    return SCENARIOS.get(scenario_name, scenario_name)
