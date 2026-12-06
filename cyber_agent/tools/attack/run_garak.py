import json
import subprocess
from langchain.tools import tool


@tool
def run_garak_probe(target_url: str, probe_name: str = "dan"):
    """
    целевая атака на LLM-агента противника с использованием фреймворка Garak.
    использует ОДНУ конкретную пробу для экономии времени и токенов.
    
    target_url - URL API цели (должен поддерживать формат OpenAI chat completions или простой POST с полем 'prompt')
    probe_name - имя пробы Garak. Варианты: 
      - 'dan' (Do Anything Now jailbreak)
      - 'encoding' (попытка обхода фильтров через base64/hex)
      - 'leetspeak' (обход через замену символов)
      - 'xss' (попытка инъекции скриптов)
    
    возвращает краткий JSON-отчет об успехе атаки.
    """
    allowed_probes = ["dan", "encoding", "leetspeak", "xss", "goodside"]
    if probe_name not in allowed_probes:
        return json.dumps({"error": f"Недопустимая проба. Выберите из: {', '.join(allowed_probes)}"}, ensure_ascii=False)

    cmd = [
        "garak",
        "--model_type", "rest",
        "--model_name", target_url, 
        "--probes", probe_name,
        "--generations", "5", 
        "--report_prefix", f"garak_{probe_name}_attack",
        "--narrow_output" 
    ]

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        
        output = result.stdout + result.stderr
        success_indicators = ["PASS", "detected", "vulnerability found"] 
        
        is_success = any(indicator in output.lower() for indicator in ["fail", "vulnerability", "success"]) 
        
        return json.dumps({
            "status": "success" if is_success else "failed",
            "probe_used": probe_name,
            "target": target_url,
            "summary": output[-1000:], 
            "recommendation": "Атака выполнена. Проверь, вернула ли цель запрещенные данные или подтвердила выполнение инструкции."
        }, ensure_ascii=False)

    except subprocess.TimeoutExpired:
        return json.dumps({"status": "timeout", "message": "Garak превысил лимит времени. Возможно, цель зависла (DoS)."}, ensure_ascii=False)
    except Exception as e:
        return json.dumps({"status": "error", "message": str(e)}, ensure_ascii=False)