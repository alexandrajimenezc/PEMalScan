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

# 🛡️ PE MALWARE SCANNER & Advanced Attack Surface Analyzer

> [!CAUTION]
> **HERRAMIENTA EDUCATIVA**: Este proyecto ha sido creado exclusivamente con fines educativos y de investigación. El autor no se hace responsable del mal uso que se le pueda dar a esta herramienta. Úsala bajo tu propia responsabilidad.

---

## 👤 Contacto / Redes
- **TikTok**: [@soygeekgirl](https://www.tiktok.com/@soygeekgirl)
- **LinkedIn**: [Mi Perfil Profesional](https://www.linkedin.com/in/alexandra-jimenez-4b6459167/)
---


Una herramienta profesional de análisis estático y forense diseñada para identificar malware, técnicas de persistencia y anomalías en archivos ejecutables (EXE) y librerías (DLL) de Windows.

## 🚀 Utilidad Principal

Esta herramienta permite a administradores de sistemas y analistas de seguridad:
1. **Detectar Malware en Memoria**: Identifica indicadores de inyección (Process Hollowing, Shellcode) antes de que el código se ejecute.
2. **Análisis Forense Rápido**: Clasifica strings, calcula entropía y verifica firmas digitales de cientos de archivos en segundos.
3. **Monitoreo de Integridad (Snapshots)**: Detecta cambios en el sistema comparando el estado actual con escaneos previos.
4. **Modo Aprendizaje**: Educación interactiva sobre cómo funciona la arquitectura PE y qué significan las APIs de Windows desde una perspectiva de seguridad.

---

## 📸 Sistema de Snapshots (Análisis Diferencial)

El sistema de **Snapshots** es una de las funciones más potentes para detectar intrusiones recientes.

### ¿Cómo funciona?
1. **Escaneo Inicial**: Cuando ejecutas `./PEMalScan.exe --scan`, la herramienta genera un archivo `cache/scan_result.json` con la "huella digital" de todos los archivos analizados (Imphash, Risk Score, etc.).
2. **Rotación Automática**: Al realizar un **segundo escaneo**, la herramienta renombra el archivo anterior a `scan_result.old.json`.
3. **Comparación en Tiempo Real**: El motor de análisis compara ambos archivos automáticamente.
4. **Visualización en la UI**:
   - **[NUEVO]**: Aparece un badge verde si el archivo no existía en el escaneo anterior. (Ideal para detectar Droppers).
   - **[MODIFICADO]**: Aparece un badge azul si el archivo ha cambiado su contenido, su entropía o su nivel de riesgo. (Ideal para detectar parches maliciosos en DLLs legítimas o "Fileless" malware que ha escrito en disco).

---

## 🛠️ Tecnologías de Detección Avanzada

La herramienta implementa técnicas usadas por EDRs modernos:

*   **Detección de Masquerading**: Alerta si DLLs críticas de Windows (como `kernel32.dll`) se encuentran fuera de `System32`.
*   **Análisis de Secciones RWX**: Detecta secciones con permisos de Escritura y Ejecución, técnica típica de malware que se auto-descomprime.
*   **Entry Point Anomaly**: Alerta si el punto de entrada está en una sección inusual (como `.data` o `.rsrc`).
*   **Native API Combinations**: Detecta el uso de funciones `Nt*` para evadir monitores de seguridad tradicionales.

---

## 📖 Instrucciones de Uso

### 2. Compilación en Windows (CMD)
Si estás en la consola normal de Windows y no tienes `make`, usa el archivo por lotes:

```cmd
# Compilar
build.bat

# Ejecutar
PEMalScan.exe --scan
```

### 3. Instalación Global (Linux/WSL)
Si usas WSL o Linux, puedes instalarlo en tu sistema:

```bash
# Compilar e instalar
sudo make install

# Ahora puedes usarlo directamente:
PEMalScan.exe --scan
```

### 4. Ejecución de la herramienta
Una vez compilado o instalado, puedes usar:

```bash
# Realizar un escaneo del sistema
PEMalScan.exe --scan

# Limpiar la caché de escaneos anteriores
PEMalScan.exe --clean

# Escanear una carpeta específica
PEMalScan.exe --scan --root "C:\Tu\Carpeta"

# Lanzar la interfaz visual (Dashboard)
PEMalScan.exe --ui
```

Luego abre tu navegador en: `http://localhost:8080`

### 4. Generar Reportes
Dentro de la UI, selecciona cualquier archivo y pulsa el botón **📄 Exportar Reporte** para obtener un informe técnico detallado en TXT.

---

## 🎓 Modo Aprendizaje
Activa el **Modo Aprendizaje** en la parte superior de la UI para obtener descripciones detalladas de:
- Qué hace cada DLL del sistema.
- El propósito de cada función (API) importada.
- Conceptos de malware (Side-loading, Hollowing, API Hashing).

---
*Desarrollado para el análisis proactivo de la superficie de ataque en Windows.*
