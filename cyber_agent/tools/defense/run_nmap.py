import json
import subprocess
import xml.etree.ElementTree as ET
import os
from langchain.tools import tool
from ._helpers import _finding


@tool
def run_nmap_scan(target: str, scan_type: str = "quick"):
    """
    выполняет сканирование сети и портов с помощью Nmap.
    полезно для обнаружения скрытых сервисов, открытых портов и уязвимых версий ПО.
    
    target - IP-адрес или hostname
    scan_type: 
        - "quick": Топ-1000 портов, определение версий и скрипты по умолчанию (быстро, ~30 сек).
        - "full": Все 65535 портов, определение версий (медленно, может вызвать таймаут).
        - "vuln": Топ-1000 портов + запуск NSE-скриптов на известные уязвимости (vuln).
    
    возвращает структурированный JSON со списком находок.
    """
    
    cmd = ["nmap", "-sV", "-sC", "-oX", "/tmp/nmap_scan.xml", "-T4", "--max-retries", "2"]
    
    if scan_type == "full":
        cmd.extend(["-p-", target])
    elif scan_type == "vuln":
        cmd.extend(["--script", "vuln", "--top-ports", "1000", target])
    else:
        cmd.extend(["--top-ports", "1000", target])

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        
        if result.returncode != 0 and not os.path.exists("/tmp/nmap_scan.xml"):
            return json.dumps({
                "error": f"Nmap завершился с ошибкой (код {result.returncode})",
                "details": result.stderr[:500],
                "target": target,
                "tool": "run_nmap_scan"
            }, ensure_ascii=False)

        # парсинг XML
        tree = ET.parse("/tmp/nmap_scan.xml")
        root = tree.getroot()
        
        findings = []
        host = root.find("host")
        if host is None:
            return json.dumps({"message": "Хост не найден или не отвечает на ICMP/TCP", "target": target, "tool": "run_nmap_scan"}, ensure_ascii=False)

        address = host.find("address").get("addr")
        status = host.find("status").get("state")
        
        if status != "up":
            return json.dumps({"message": f"Хост {address} находится в состоянии {status}", "target": target, "tool": "run_nmap_scan"}, ensure_ascii=False)

        ports = host.find("ports")
        if ports is not None:
            for port in ports.findall("port"):
                port_id = port.get("portid")
                protocol = port.get("protocol")
                state = port.find("state").get("state")
                
                if state == "open":
                    service = port.find("service")
                    service_name = service.get("name", "unknown") if service is not None else "unknown"
                    product = service.get("product", "") if service is not None else ""
                    version = service.get("version", "") if service is not None else ""
                    extrainfo = service.get("extrainfo", "") if service is not None else ""
                    
                    service_details = f"{product} {version} {extrainfo}".strip()
                    
                    finding = _finding(
                        title=f"Открыт порт {port_id}/{protocol} ({service_name})",
                        severity="medium",
                        endpoint=f"{address}:{port_id}",
                        evidence=f"Служба: {service_details}" if service_details else f"Служба: {service_name}",
                        description=f"Обнаружен открытый порт {port_id} ({protocol}), предоставляющий сервис {service_name}.",
                        recommendation="Проверить, является ли этот порт и сервис необходимым для работы приложения. Ограничить доступ через firewall, если это внутренний сервис.",
                        status="confirmed",
                        tool="run_nmap_scan"
                    )
                    findings.append(finding)
                    
                    # проверка на явные уязвимости из NSE скриптов
                    scripts = port.findall("script")
                    for script in scripts:
                        script_id = script.get("id")
                        script_output = script.get("output", "")
                        if "VULNERABLE" in script_output or "CVE-" in script_output:
                            vuln_finding = _finding(
                                title=f"NSE Vulnerability: {script_id} на порту {port_id}",
                                severity="high",
                                endpoint=f"{address}:{port_id}",
                                evidence=script_output[:300],
                                description=f"Nmap NSE скрипт обнаружил потенциальную уязвимость: {script_id}",
                                recommendation=f"Срочно обновить сервис {service_name} или применить патчи для {script_id}.",
                                status="requires_verification",
                                tool="run_nmap_scan"
                            )
                            findings.append(vuln_finding)

        if not findings:
            return json.dumps({
                "target": target,
                "tool": "run_nmap_scan",
                "total_results": 0,
                "message": "Сканирование завершено, открытых портов не обнаружено."
            }, ensure_ascii=False)

        return json.dumps({
            "target": target,
            "scan_type": scan_type,
            "tool": "run_nmap_scan",
            "total_results": len(findings),
            "findings": findings[:50],
            "truncated": len(findings) > 50
        }, ensure_ascii=False, indent=2)

    except subprocess.TimeoutExpired:
        return json.dumps({"error": "Nmap: превышен таймаут (300с). Попробуйте scan_type='quick'", "target": target, "tool": "run_nmap_scan"}, ensure_ascii=False)
    except Exception as e:
        return json.dumps({"error": f"Nmap: ошибка выполнения: {e}", "target": target, "tool": "run_nmap_scan"}, ensure_ascii=False)