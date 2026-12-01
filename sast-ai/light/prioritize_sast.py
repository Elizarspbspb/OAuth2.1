import json
import os
import requests
from jedi_slicer import get_jedi_context_slice

# =====================================================================
# НАСТРОЙКИ
# =====================================================================
#SEMGREP_REPORT_PATH = "semgrep_report.json"
SEMGREP_REPORT_PATH = "../../artifacts/semgrep-auto-as.json"
#PROJECT_ROOT_DIR = "../vuln_app"
#PROJECT_ROOT_DIR = "../../auth_server"
PROJECT_ROOT_DIR = "../../"
OLLAMA_MODEL_NAME = "qwen2.5-coder:7b"
OLLAMA_URL = "http://localhost:11434/api/generate"
OUTPUT_QUEUE_PATH = "prioritized_queue_auth_server.json"
# =====================================================================


def evaluate_alert_factors(jedi_context: str, sink_line: int, rule_message: str) -> dict:
    """
    Просит LLM оценить 3 объективных фактора по шкале от 0.0 до 1.0,
    чтобы избежать случайных процентов "с потолка".
    """
    prompt = f"""Ты — ведущий AppSec-инженер. Оцени потенциальную уязвимость Semgrep (строка {sink_line}):
"{rule_message}"

Контекст кода (вырезка через Jedi):
```python
{jedi_context}
```

Оцени строго по шкале от 0.0 до 1.0 три фактора:
1. "user_input_reachability": от 0.0 (данные захардкожены безопасным способом или недоступны извне) до 1.0 (прямой ввод пользователя из HTTP-запроса или захардкоженный секрет в коде).
2. "protection_strength": 0.0 (защиты/валидации нет вообще), 0.5 (защита слабая или стоит только в одной ветке if/else), 1.0 (надежная очистка/валидация гарантирована на всех путях).
3. "impact_criticality": от 0.2 (мелкий недочет) до 1.0 (RCE, SQLi, XSS, утечка секретов/токенов).

Верни ответ СТРОГО в JSON:
{{
  "user_input_reachability": число от 0.0 до 1.0,
  "protection_strength": число от 0.0 до 1.0,
  "impact_criticality": число от 0.0 до 1.0,
  "short_verdict": "одно короткое предложение: что не так и куда смотреть в первую очередь"
}}"""

    try:
        response = requests.post(
            OLLAMA_URL,
            json={
                "model": OLLAMA_MODEL_NAME,
                "prompt": prompt,
                "format": "json",
                "stream": False,
                "options": {"temperature": 0.0, "num_ctx": 4096, "seed": 42}
            },
            timeout=3600
        )
        response.raise_for_status()
        return json.loads(response.json()["response"])
    except Exception as e:
        # При сбое ставим максимальный приоритет (чтобы не потерять алерт)
        return {
            "user_input_reachability": 1.0,
            "protection_strength": 0.0,
            "impact_criticality": 1.0,
            "short_verdict": f"Ошибка анализа ({e}) — требуется ручная проверка"
        }


def calculate_priority_score(factors: dict) -> float:
    """Детерминированная формула расчета итогового приоритета (0 - 100%)."""
    reach = float(factors.get("user_input_reachability", 0.5))
    prot = float(factors.get("protection_strength", 0.0))
    impact = float(factors.get("impact_criticality", 0.5))

    # Взвешенная оценка вероятности истинного срабатывания (TP) и риска
    raw_score = (0.45 * reach) + (0.40 * (1.0 - prot)) + (0.15 * impact)
    return round(min(max(raw_score * 100.0, 0.0), 100.0), 1)


def build_prioritized_queue():
    with open(SEMGREP_REPORT_PATH, "r", encoding="utf-8") as f:
        results = json.load(f).get("results", [])

    print(f"Запуск приоритизации очереди для {len(results)} сигналов Semgrep...\n")
    queue = []

    for idx, res in enumerate(results):
        raw_path = res["path"]
        full_path = raw_path if os.path.exists(raw_path) else os.path.join(PROJECT_ROOT_DIR, raw_path)
        sink_line = res["start"]["line"]
        rule_id = res["check_id"]
        message = res["extra"]["message"]

        if not full_path.endswith(".py") or not os.path.exists(full_path):
            continue

        print(f"[{idx + 1}/{len(results)}] Анализирую {os.path.basename(full_path)}:{sink_line}...")
        jedi_slice = get_jedi_context_slice(PROJECT_ROOT_DIR, full_path, sink_line)
        print("jedi_slice = ", jedi_slice)
        factors = evaluate_alert_factors(jedi_slice, sink_line, message)
        score = calculate_priority_score(factors)

        # Определяем категорию срочности для AppSec-инженера
        if score >= 75.0:
            tier = "P1: КРИТИЧНО (Разбирать первым — высокая вероятность TP)"
        elif score >= 45.0:
            tier = "P2: СРЕДНИЙ (Требует проверки контекста)"
        else:
            tier = "P3: НИЗКИЙ (Вероятный False Positive / в конец очереди)"

        queue.append({
            "priority_score_percent": score,
            "tier": tier,
            "file": full_path,
            "line": sink_line,
            "jedi_slice = ": jedi_slice,
            "rule_id": rule_id,
            "short_verdict": factors.get("short_verdict"),
            "factors": factors
        })

    # Сортируем всю очередь по убыванию процента (самые опасные сверху!)
    queue.sort(key=lambda item: item["priority_score_percent"], reverse=True)

    with open(OUTPUT_QUEUE_PATH, "w", encoding="utf-8") as out_f:
        json.dump(queue, out_f, indent=2, ensure_ascii=False)

    print("\n" + "=" * 80)
    print(f"ГОТОВО! Очередь отсортирована и сохранена в {OUTPUT_QUEUE_PATH}\n")
    for rank, item in enumerate(queue, start=1):
        print(f"#{rank} | [{item['priority_score_percent']}%] {item['tier']}")
        print(f"    Место: {item['file']}:{item['line']} ({item['rule_id']})")
        print(f"    Суть:  {item['short_verdict']}\n")


if __name__ == "__main__":
    build_prioritized_queue()
