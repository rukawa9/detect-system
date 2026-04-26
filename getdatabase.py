import json
import os

def restore_files(json_data):
    # 定义你的毕设目标根目录
    base_path = r"E:\BiShe\4DEMO\demo_system3\clone_database"
    
    try:
        # 如果是字符串则解析，如果是列表则直接使用
        data = json.loads(json_data) if isinstance(json_data, str) else json_data
    except Exception as e:
        print(f"解析失败: {e}")
        return

    print(f"开始恢复文件至: {base_path}\n" + "-"*30)

    for item in data:
        repo = item.get("repo_name", "unknown_repo")
        relative_path = item.get("path", "unnamed_file")
        content = item.get("content", "")

        # 拼接完整路径：根目录 \ 仓库名 \ 文件路径
        # 使用 os.path.join 自动处理反斜杠，避免手动拼接出错
        target_full_path = os.path.join(base_path, repo, relative_path)
        
        # 获取该文件所在的目录
        target_dir = os.path.dirname(target_full_path)
        
        # 递归创建目录
        if not os.path.exists(target_dir):
            os.makedirs(target_dir)
        
        # 写入代码内容
        try:
            with open(target_full_path, "w", encoding="utf-8") as f:
                f.write(content)
            print(f"已恢复: {repo} -> {relative_path}")
        except Exception as e:
            print(f"无法写入文件 {target_full_path}: {e}")

    print("-"*30 + "\n所有文件恢复完成！")

if __name__ == "__main__":
    # 这里放置你提供的 JSON 字符串数据

    with open("database.json", "r", encoding="utf-8") as f:
        raw_data = f.read()
    restore_files(raw_data)