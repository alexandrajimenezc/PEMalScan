```text

,-.----.                       ____                                                                      
\    /  \      ,---,.        ,'  , `.             ,--,     .--.--.                                       
|   :    \   ,'  .' |     ,-+-,.' _ |           ,--.'|    /  /    '.                                     
|   |  .\ :,---.'   |  ,-+-. ;   , ||           |  | :   |  :  /`. /                              ,---,  
.   :  |: ||   |   .' ,--.'|'   |  ;|           :  : '   ;  |  |--`                           ,-+-. /  | 
|   |   \ ::   :  |-,|   |  ,', |  ':  ,--.--.  |  ' |   |  :  ;_       ,---.     ,--.--.    ,--.'|'   | 
|   : .   /:   |  ;/||   | /  | |  || /       \ '  | |    \  \    `.   /     \   /       \  |   |  ,"' | 
;   | |`-' |   :   .''   | :  | :  |,.--.  .-. ||  | :     `----.   \ /    / '  .--.  .-. | |   | /  | | 
|   | ;    |   |  |-,;   . |  ; |--'  \__\/: . .'  : |__   __ \  \  |.    ' /    \__\/: . . |   | |  | | 
:   ' |    '   :  ;/||   : |  | ,     ," .--.; ||  | '.'| /  /`--'  /'   ; :__   ," .--.; | |   | |  |/  
:   : :    |   |    \|   : '  |/     /  /  ,.  |;  :    ;'--'.     / '   | '.'| /  /  ,.  | |   | |--'   
|   | :    |   :   .';   | |`-'     ;  :   .'   \  ,   /   `--'---'  |   :    :;  :   .'   \|   |/       
`---'.|    |   | ,'  |   ;/         |  ,     .-./---`-'               \   \  / |  ,     .-./'---'        
  `---`    `----'    '---'           `--`---'                          `----'   `--`---'                 
                                                                                                         

    _____  _________              ________               __     ________.__       .__   
  / ___ \/   _____/ ____ ___.__./  _____/  ____   ____ |  | __/  _____/|__|______|  |  
 / / ._\ \_____  \ /  _ <   |  /   \  ____/ __ \_/ __ \|  |/ /   \  ___|  \_  __ \  |  
<  \_____/        (  <_> )___  \    \_\  \  ___/\  ___/|    <\    \_\  \  ||  | \/  |__
 \_____\/_______  /\____// ____|\______  /\___  >\___  >__|_ \\______  /__||__|  |____/
                \/       \/            \/     \/     \/     \/       \/                 
```

# 🛡️ PEMalScan Ecosystem

> [!IMPORTANT]
> **HERRAMIENTA EDUCATIVA**: Este proyecto es una suite de herramientas forenses de análisis estático diseñada para la investigación de amenazas en Windows.

Este repositorio contiene dos presentaciones complementarias de la misma potente tecnología:
1.  **PEMalScan CLI/Standalone**: El motor principal con interfaz web independiente.
2.  **PEMalScan VS Code Extension**: Integración directa en el IDE para un flujo de trabajo "Security-First".

---

## Un café
- **TikTok**: [@soygeekgirl](https://www.tiktok.com/@soygeekgirl)
- **LinkedIn**: [Alexandra Jimenez](https://www.linkedin.com/in/alexandra-jimenez-4b6459167/)

---

##  1. PEMalScan (Herramienta Standalone)

Ubicada en la carpeta `/PEMalScan`. Ideal para analistas de malware y automatización.

### Utilidad Principal
- **Detectar Malware en Memoria**: Identifica indicadores de inyección.
- **Análisis Forense Rápido**: Calcula entropía y verifica firmas.
- **Snapshots**: Detecta cambios (Nuevos/Modificados) comparando escaneos previos.

### Uso Rápido
```bash
buil.bat  # Te genera el binario y puedes añadir el binario y usar 
PEMalScan --scan
PEMalScan --scan
```

```bash
./PEMalScan.exe --scan    # Escaneo inicial
./PEMalScan.exe --ui      # Lanza Dashboard en http://localhost:8080
```

---

##  2. PEMalScan VS Code Extension

Ubicada en la carpeta `/vscode-pemalscan`. Diseñada para desarrolladores y analistas que prefieren no salir de su entorno de trabajo.

### Por qué usarla
- **Flujo de Trabajo Integrado**: Escanea binarios directamente desde el explorador de archivos de VS Code.
- **Aprendizaje en Tiempo Real**: Modo Aprendizaje integrado con tooltips educativos en el IDE.
- **Manejo Inteligente de Datos**: Recuperación automática de caché y servidor de emergencia si el reporte es demasiado pesado para el editor.

### Instalación
1. Ve a la carpeta `vscode-pemalscan`.
2. Empaqueta la extensión: `npx vsce package`.
3. Instala el archivo `.vsix` en VS Code.

---

## Tecnologías Comunes (Ecosistema)

Ambas herramientas comparten el mismo motor de detección avanzado:
*   **Detección de Masquerading**: Localiza DLLs del sistema fuera de su sitio.
*   **Análisis de Secciones RWX**: Detecta código auto-descomprimido.
*   **Entry Point Anomaly**: Alerta sobre puntos de entrada inusuales.
*   ** Modo Aprendizaje**: Iconos interactivos `?` y explicaciones detalladas sobre APIs (Nt*), secciones (.text, .rsrc) y técnicas de malware.

---

## 🔒 Privacidad y Seguridad

PEMalScan ha sido diseñado con un enfoque de **cero intrusión**:
- **Servidor Local**: La extensión solo levanta un servidor HTTP local cuando el usuario solicita "Abrir en Navegador" para reportes pesados. Este servidor es temporal y se puede apagar manualmente con el botón 🛑.
- **Gestión de Archivos**: La herramienta no modifica ni borra archivos del sistema sin intervención. La limpieza de caché es un proceso manual guiado para garantizar la máxima transparencia en entornos VS Code.
- **Sin Telemetría**: La herramienta no envía datos a servidores externos; todo el análisis ocurre localmente en tu máquina.

---
*Desarrollado para el análisis proactivo de la superficie de ataque en Windows.*
