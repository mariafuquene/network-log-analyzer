import os
import re
import json
import pandas as pd
from google import genai
from google.genai import types

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")

# Muestra de log simulación de servidor para pruebas
LOG_EJEMPLO = """
192.168.1.50 - - [25/Jul/2026:10:00:01] "GET /index.html HTTP/1.1" 200 1024
185.220.101.5 - - [25/Jul/2026:10:00:05] "POST /login HTTP/1.1" 401 512
185.220.101.5 - - [25/Jul/2026:10:00:06] "POST /login HTTP/1.1" 401 512
185.220.101.5 - - [25/Jul/2026:10:00:07] "POST /login HTTP/1.1" 401 512
185.220.101.5 - - [25/Jul/2026:10:00:08] "POST /login HTTP/1.1" 401 512
185.220.101.5 - - [25/Jul/2026:10:00:09] "POST /login HTTP/1.1" 200 2048
45.33.32.156 - - [25/Jul/2026:10:01:00] "GET /etc/passwd HTTP/1.1" 403 256
45.33.32.156 - - [25/Jul/2026:10:01:02] "GET /admin' OR '1'='1 HTTP/1.1" 500 128
"""

def parsear_log_trafico(log_text):
    """Extrae IPs, códigos HTTP y detecta comportamiento anómalo usando Pandas."""
    lineas = log_text.strip().split("\n")
    patron = r'(\d+\.\d+\.\d+\.\d+).*?"(\w+)\s+(.*?)\s+HTTP/.*?"\s+(\d+)'
    
    registros = []
    for linea in lineas:
        m = re.search(patron, linea)
        if m:
            registros.append({
                "ip": m.group(1),
                "metodo": m.group(2),
                "ruta": m.group(3),
                "status": int(m.group(4))
            })
            
    df = pd.DataFrame(registros)
    
    # Detección de patrones
    resumen_ips = df['ip'].value_counts().to_dict()
    errores_4xx_5xx = df[df['status'] >= 400]['ip'].value_counts().to_dict()
    
    return {
        "total_peticiones": len(df),
        "solicitudes_por_ip": resumen_ips,
        "peticiones_sospechosas_o_fallidas": errores_4xx_5xx,
        "muestra_rutas": df[['ip', 'ruta', 'status']].to_dict(orient='records')
    }

def generar_reporte_auditoria(datos_log):
    client = genai.Client(api_key=GEMINI_API_KEY)
    
    prompt = f"""
    Eres un especialista en Seguridad de Redes y Análisis Forense Digital.
    Analiza los siguientes datos extraídos de un archivo de registro (log) y genera un informe de auditoría.

    DATOS DEL LOG DE RED:
    {json.dumps(datos_log, indent=2)}

    Genera un informe estructurado que incluya:
    1. **Resumen de Tráfico**: Evaluación del volumen de peticiones.
    2. **Amenazas Detectadas**: Identifica si hay ataques de Fuerza Bruta, Inyección SQL o Directory Traversal señalando la IP atacante.
    3. **Nivel de Severidad**: (Bajo, Medio, Alto, Crítico).
    4. **Recomendaciones de Firewall/Mitigación**: Reglas IP/Iptables que se deberían aplicar para bloquear el tráfico malicioso.
    """
    
    response = client.models.generate_content(
        model='gemini-2.5-flash',
        contents=prompt
    )
    return response.text

def main():
    print("🔍 Analizando archivo de registro de red...")
    datos_extraidos = parsear_log_trafico(LOG_EJEMPLO)
    
    print("🤖 Generando informe de seguridad con IA...")
    informe = generar_reporte_auditoria(datos_extraidos)
    
    print("\n" + "="*50)
    print("📋 INFORME DE AUDITORÍA DE RED")
    print("="*50 + "\n")
    print(informe)

if __name__ == "__main__":
    main()
