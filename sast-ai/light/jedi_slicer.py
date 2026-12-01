import os
import re
import jedi


def get_full_definition_lines(def_obj, file_lines: list[str]) -> tuple[int, int]:
    """Возвращает точные начальную и конечную строки любого многострочного объекта Jedi."""
    try:
        tree_def = def_obj._name.tree_name.get_definition()
        if tree_def is not None:
            start_line, _ = tree_def.start_pos
            end_line, _ = tree_def.end_pos
            return start_line, min(end_line, len(file_lines))
    except Exception:
        pass
    return def_obj.line, def_obj.line


def get_jedi_context_slice(project_dir: str, file_path: str, target_line: int) -> str:
    with open(file_path, "r", encoding="utf-8") as f:
        source_code = f.read()
    lines = source_code.splitlines()

    if not lines or target_line < 1 or target_line > len(lines):
        return f"# Ошибка: строка {target_line} вне диапазона файла (всего строк: {len(lines)})"

    project = jedi.Project(path=project_dir)
    script = jedi.Script(code=source_code, path=file_path, project=project)

    # 1. Находим границы целевой функции
    context_func = script.get_context(line=target_line)
    func_start, func_end = (target_line, target_line)
    if context_func and context_func.type == "function":
        func_start, func_end = get_full_definition_lines(context_func, lines)

    collected_blocks = []
    seen_locations = set()

    # 2. Сканируем ВСЕ строки от начала функции до target_line включительно,
    # чтобы подтянуть не только переменные со строки срабатывания, но и все вызываемые санитайзеры выше!
    scan_end = min(target_line, len(lines))
    for current_line in range(func_start, scan_end + 1):
        line_text = lines[current_line - 1]
        for match in re.finditer(r"\b[a-zA-Z_][a-zA-Z0-9_]*\b", line_text):
            col = match.start()
            try:
                definitions = script.goto(line=current_line, column=col, follow_imports=True)
            except Exception:
                continue

            for d in definitions:
                if not d.module_path or "site-packages" in str(d.module_path) or "lib/python" in str(d.module_path):
                    continue
                if d.line is None:
                    continue

                # Пропускаем локальные переменные, которые и так находятся внутри целевой функции
                if (
                    os.path.abspath(d.module_path) == os.path.abspath(file_path)
                    and func_start <= d.line <= func_end
                ):
                    continue

                loc_key = (str(d.module_path), d.line)
                if loc_key in seen_locations:
                    continue
                seen_locations.add(loc_key)

                with open(d.module_path, "r", encoding="utf-8") as df:
                    def_lines = df.read().splitlines()

                start_l, end_l = get_full_definition_lines(d, def_lines)
                snippet = "\n".join(
                    f"{l_num:4d} | {def_lines[l_num - 1]}"
                    for l_num in range(start_l, end_l + 1)
                )
                rel_file = os.path.relpath(d.module_path, project_dir)
                collected_blocks.append(f"# Внешнее определение {d.name} ({rel_file}):\n{snippet}")

    # 3. Добавляем саму целевую функцию целиком
    if context_func and context_func.type == "function":
        func_snippet = "\n".join(
            f"{l_num:4d} | {lines[l_num - 1]}"
            for l_num in range(func_start, func_end + 1)
        )
        collected_blocks.append(f"# Целевая функция {context_func.name}:\n{func_snippet}")
    else:
        collected_blocks.append(f"# Целевая строка:\n{target_line:4d} | {lines[target_line - 1]}")

    return "\n\n".join(collected_blocks)

#if __name__ == "__main__":
#    result = get_jedi_context_slice(
#        project_dir="../auth_server",
#        file_path="../auth_server/my_auth_server.py",
#        target_line=192
#    )
#    print(result)