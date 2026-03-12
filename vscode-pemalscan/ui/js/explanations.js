/* ────────────────────────────────────────────────────────────────────────
   explanations.js — Diccionarios educativos para el PE MALWARE SCANNER
   Separado para mejorar la mantenibilidad y legibilidad del código.
   ──────────────────────────────────────────────────────────────────────── */

const dictionary = {
  'Entropy': 'La entropía mide el desorden de los datos (0-8). Una entropía muy alta (>7.2) suele indicar que el archivo está comprimido o cifrado, técnica común en malware para ocultar su código.',
  'Imphash': 'Import Hash. Es un hash de las funciones que importa el programa. Permite identificar familias de malware aunque cambien su nombre o strings, porque suelen usar las mismas APIs.',
  'PE Anomalies': 'Indican características fuera de lo común en la estructura del archivo ejecutable, como nombres de sección extraños o fechas de creación futuras.',
  'Sections': 'Partes del archivo PE. .text suele contener el código, .data los datos, y .rsrc los recursos (iconos, etc).',
  'Microsoft Binary': 'Este binario parece ser parte original de Windows o una aplicación firmada por Microsoft, lo que reduce la probabilidad de que sea malware (aunque no la elimina si ha sido infectado).',
  'Behavioral Indicators': 'Combinaciones de funciones (callbacks, APIs) que sugieren comportamientos específicos como espionaje o inyección de código.',
  'Managed Code (.NET)': 'Este binario utiliza el entorno .NET (CLR). A diferencia de los programas nativos, sus funciones y librerías a menudo se gestionan de forma interna y no siempre aparecen en la tabla de imports tradicional del archivo PE.',
  'DLL Side-Loading': 'Malware que usa el orden de búsqueda de Windows para cargar una DLL maliciosa en lugar de una legítima al estar en la misma carpeta que el ejecutable.',
  'DLL Injection': 'Inyección de código malicioso dentro de un proceso legítimo (ej: explorer.exe) para ocultar actividad y evadir detección.',
  'Process Hollowing': 'El malware lanza un proceso legítimo suspendido, vacía su memoria y la reemplaza con código dañino.',
  'Reflective Loading': 'Carga de DLL directamente en memoria sin pasar por el cargador oficial de Windows, evitando aparecer en listas de módulos estándar.',
  'API Hashing': 'Ocultar funciones calculando un hash de su nombre en lugar de importarlas. Hace que la tabla de importaciones parezca limpia.',
  'Masquerading': 'Imitación de archivos legítimos del sistema (nombre, icono) para evitar sospechas del analista.',
  'Indirect Syscalls': 'Técnica avanzada para evadir EDRs llamando directamente al kernel (Nt*) en lugar de usar las funciones de Windows habituales.',
  'DLL Hijacking Risk': 'Riesgo de que un programa cargue una DLL maliciosa porque busca en su propia carpeta antes que en las carpetas protegidas del sistema.'
};

const sectionExplanations = {
  '.text':   'Contiene el código ejecutable del programa. Es el "cerebro" que el procesador lee para ejecutar instrucciones.',
  '.rdata':  'Datos de solo lectura (Read-only Data), como tablas de importación, constantes y cadenas de texto que no deben cambiar.',
  '.data':   'Datos globales y variables estáticas que el programa puede leer y escribir durante su ejecución.',
  '.pdata':  'Información para el manejo de excepciones en arquitecturas x64 (Procedural Data). Ayuda al sistema a recuperarse de errores.',
  '.rsrc':   'Recursos del programa: iconos, imágenes, menús, diálogos y metadatos de versión.',
  '.reloc':  'Tabla de reubicaciones (Relocations). Permite que el programa se cargue en una dirección de memoria distinta a la original.',
  '.idata':  'Import Data: Contiene la dirección de las funciones que el programa necesita de otras DLLs.',
  '.didat':  'Delay Import Data: Librerías que el programa solo cargará cuando realmente necesite una de sus funciones (carga retardada).',
  '.edata':  'Export Data: Lista de funciones que este archivo ofrece a otros programas (común en DLLs).',
  '.tls':    'Thread Local Storage: Datos específicos para cada hilo de ejecución en programas multihilo.',
  '.bss':    'Datos no inicializados. Reserva espacio en memoria para variables que empezarán valiendo cero.',
  '.imrsiv': 'Datos relacionados con aplicaciones de la interfaz moderna de Windows (Metro/UWP).',
  'minATL':  'Pequeña sección usada por la librería ATL (Active Template Library) de Microsoft.',
  '_RDATA':  'Variante de .rdata (usada a menudo por compiladores de Microsoft para datos de solo lectura específicos).'
};

const dllExplanations = {
  'kernel32.dll': 'Gestión básica del sistema: memoria, archivos, hilos y procesos.',
  'user32.dll': 'Interfaz de usuario: manejo de ventanas, botones, menús y entrada de ratón/teclado.',
  'advapi32.dll': 'Servicios avanzados de Windows: registro, servicios del sistema, cuentas de usuario.',
  'gdi32.dll': 'Graphics Device Interface: dibujo de gráficos 2D, vectores y fuentes.',
  'ws2_32.dll': 'Windows Sockets: la base para comunicaciones de red (TCP/UDP, sockets).',
  'wininet.dll': 'Funciones de alto nivel para Internet: protocolos HTTP y FTP.',
  'winhttp.dll': 'Implementación de HTTP diseñada para servicios y comunicación servidor-a-servidor.',
  'shell32.dll': 'Interfaz del Explorador de Windows: gestión de archivos, carpetas y objetos del shell.',
  'ole32.dll': 'Object Linking and Embedding: tecnología para comunicación entre componentes (COM).',
  'ntdll.dll': 'Capa de acceso directo al núcleo (NT Layer): contiene las llamadas directas al sistema (syscalls).',
  'shlwapi.dll': 'Utilidades ligeras para manipulación de rutas de archivos, URLs y cadenas.',
  'crypt32.dll': 'Crypto API: manejo de certificados, cifrado y firma digital.',
  'imm32.dll': 'Input Method Manager: soporte para entrada de idiomas complejos.',
  'msvcrt.dll': 'Librería estándar de C: funciones básicas como printf, malloc, etc.',
  'ucrtbase.dll': 'Librería base de C Runtime (Universal CRT) usada en versiones modernas de Windows.',
  'dbghelp.dll': 'Soporte para depuración: lectura de símbolos y volcado de memoria (dumps).',
  'iphlpapi.dll': 'IP Helper: configuración y estadísticas de los protocolos de red (IP, adaptadores).',
  'winspool.drv': 'Gestión de colas de impresión y comunicación con impresoras.',
  'shlwapi.dll': 'Utilidades de Shell: manejo de rutas de archivos, URLs y autocompletado.',
  'wintrust.dll': 'Verificación de firmas digitales y confianza en archivos.',
  'wtsapi32.dll': 'Windows Terminal Services: gestión de sesiones de escritorio remoto.',
  'userenv.dll': 'User Environment: perfiles de usuario, variables de entorno y políticas.',
  'rpcrt4.dll': 'Remote Procedure Call Runtime: base para la comunicación entre procesos (RPC).',
  'setupapi.dll': 'Instalación de dispositivos y drivers.',
  'version.dll': 'Consulta de información de versión y metadatos de archivos.'
};

const funcExplanations = {
  // Fundamentales
  'GetCurrentThreadId': 'Obtiene el ID del hilo actual (básico para multihilo).',
  'GetCurrentProcessId': 'Obtiene el ID del proceso actual.',
  'GetSystemTimeAsFileTime': 'Obtiene la hora actual (usado para logs o timestamps).',
  'QueryPerformanceCounter': 'Reloj de alta resolución (usado para medir tiempos exactos o evasión).',
  'GetCurrentProcess': 'Obtiene un pseudo-manejador para el proceso actual.',
  'SetUnhandledExceptionFilter': 'Captura errores críticos antes de que el programa muera (usado por malware para evitar depuradores).',
  'UnhandledExceptionFilter': 'Lógica por defecto ante errores no controlados.',
  'TerminateProcess': 'Finaliza un proceso de forma inmediata.',
  'GetLastError': 'Recupera el código del último error ocurrido.',
  'CloseHandle': 'Cierra un objeto abierto (archivo, hilo, proceso) para liberar memoria.',
  'GetProcAddress': 'Busca una función dentro de una DLL dinámicamente (típico de malware para "esconder" sus imports).',
  'GetModuleHandleW': 'Obtiene el acceso a una DLL ya cargada en memoria.',
  'Sleep': 'Pausa la ejecución (usado para esperar o evadir sandboxes).',
  'IsDebuggerPresent': 'Verifica si el programa está siendo analizado por un depurador (Anti-Debug).',
  'VirtualAlloc': 'Reserva o confirma una región de memoria (típico para alojar shellcode).',
  'VirtualProtect': 'Cambia los permisos de memoria (ej: de lectura a ejecución para malware).',
  'RegCloseKey': 'Cierra una llave abierta en el Registro de Windows.',
  'GetTickCount': 'Milisegundos desde el arranque (usado para medir tiempos y evadir análisis).',
  'GetTickCount64': 'Versión de 64 bits de GetTickCount (evita el desbordamiento después de 49 días).',

  // Archivos
  'PathFileExistsW': 'Verifica si un archivo o carpeta existe en la ruta dada.',
  'PathIsRelativeW': 'Comprueba si una ruta es relativa o absoluta.',
  'CreateFileW': 'Crea o abre un archivo o dispositivo.',
  'WriteFile': 'Escribe datos en un archivo.',
  'ReadFile': 'Lee datos de un archivo.',
  'DeleteFileW': 'Borra un archivo del disco.',
  'CreateDirectoryW': 'Crea una nueva carpeta.',

  // WTS (Terminal Services)
  'WTSFreeMemory': 'Libera memoria reservada por funciones de Terminal Services.',
  'WTSQueryUserToken': 'Obtiene el token del usuario en una sesión (usado para saltar de sesión).',
  'WTSSendMessageW': 'Envía un mensaje al escritorio de un usuario.',
  'WTSQuerySessionInformationW': 'Obtiene info sobre una sesión (usuario, nombre de equipo, etc).',

  // Seguridad / SID / Tokens
  'OpenProcessToken': 'Accede al token de seguridad de un proceso para ver sus permisos.',
  'AdjustTokenPrivileges': 'Habilita o deshabilita privilegios (ej: SeDebugPrivilege).',
  'AllocateAndInitializeSid': 'Crea un identificador de seguridad (SID) para un grupo o usuario.',
  'CheckTokenMembership': 'Verifica si un proceso es administrador o pertenece a un grupo.',
  'GetTokenInformation': 'Obtiene detalles del token de seguridad de un proceso.',

  // WinHTTP / Networking
  'WinHttpOpen': 'Inicializa el uso de funciones HTTP de Windows.',
  'WinHttpConnect': 'Especifica el servidor de destino para una petición HTTP.',
  'WinHttpOpenRequest': 'Crea un manejador de petición HTTP (GET, POST).',
  'WinHttpSendRequest': 'Envía una petición HTTP a un servidor remoto.',
  'WinHttpReceiveResponse': 'Espera y recibe la respuesta del servidor web.',

  // RPC / COM
  'NdrClientCall2': 'Ejecuta una llamada a un procedimiento remoto.',
  'RpcServerListen': 'Pone al servidor RPC en espera de peticiones.',
  'CoInitializeEx': 'Inicializa la librería COM para su uso en un hilo.',
  'CoCreateInstance': 'Crea un objeto COM (componente de software reutilizable).',

  // Varios
  'WinVerifyTrust': 'Verifica la integridad y firma digital de un archivo.',
  'LoadLibraryW': 'Carga una DLL dinámicamente en tiempo de ejecución.',
  'LoadLibraryExW': 'Carga un módulo con opciones de búsqueda adicionales.',
  'FreeLibrary': 'Descarga una DLL de la memoria.',
  'OutputDebugStringW': 'Envía una cadena al depurador para logging.',
  'RegOpenKeyExW': 'Abre una llave del Registro de Windows.',
  'RegQueryValueExW': 'Lee un valor del Registro.',
  'RegSetValueExW': 'Escribe un valor en el Registro.',
  'ShellExecuteExW': 'Ejecuta una acción sobre un archivo (como lanzarlo).',
  'MessageBoxW': 'Muestra un aviso visual al usuario.',
  'OpenSCManagerW': 'Abre el administrador de servicios del sistema.',
  'CreateServiceW': 'Crea un nuevo servicio que corre en segundo plano.',

  // --- BATCH 4: Power, IPC, Services, Trace & Device Management ---
  // Energía (Power)
  'GetSystemPowerStatus': 'Obtiene el estado de la batería y si el equipo está enchufado.',
  'PowerGetActiveScheme': 'Recupera el plan de energía actual (Equilibrado, Ahorro, etc).',
  'PowerSetActiveScheme': 'Cambia el plan de energía del sistema.',

  // IPC / Named Pipes
  'CreateNamedPipeW': 'Crea un canal de comunicación (Pipe) para hablar con otros procesos.',
  'ConnectNamedPipe': 'Espera a que un cliente se conecte al canal de comunicación.',
  'DisconnectNamedPipe': 'Cierra la conexión en el canal Pipe.',
  'DeviceIoControl': 'Comunica directamente con un driver de hardware o núcleo (Low-level).',

  // Servicios
  'StartServiceW': 'Inicia la ejecución de un servicio del sistema.',
  'ControlService': 'Envía comandos (parar, pausar) a un servicio activo.',
  'SetServiceStatus': 'Informa al sistema sobre el estado actual del servicio.',
  'OpenServiceW': 'Abre un servicio para configuración o control.',

  // Telemetría (Trace)
  'EventRegister': 'Registra al programa para enviar telemetría a Windows.',
  'EventWrite': 'Escribe un evento en el registro de rastreo del sistema.',
  'StartTraceW': 'Inicia una sesión de captura de eventos del sistema.',

  // Dispositivos (CfgMgr)
  'CM_Get_DevNode_Registry_PropertyW': 'Lee propiedades de hardware desde el Registro.',

  // Avanzadas
  'SetConsoleCtrlHandler': 'Define qué hacer cuando se pulsa Ctrl+C en la consola.',
  'GetTempPathW': 'Obtiene la ruta a la carpeta de archivos temporales.',
  'SetEndOfFile': 'Corta un archivo en la posición actual (cambia su tamaño).',
  'AcquireSRWLockExclusive': 'Bloqueo exclusivo de un recurso (nadie más puede acceder).',
  'AcquireSRWLockShared': 'Bloqueo de lectura (otros pueden leer, nadie puede escribir).',
  'InitializeSRWLock': 'Prepara un bloqueo de lectura/escritura rápido (Slim RW).',
  'NtUnmapViewOfSection': 'Desmapea memoria (usado en Process Hollowing para vaciar el código original de un proceso).',
  'NtCreateThreadEx': 'Crea un hilo en un proceso remoto (técnica de inyección avanzada).',
  'VirtualAllocEx': 'Reserva memoria en un proceso externo (paso previo a la inyección de código).',
  'ResumeThread': 'Reanuda la ejecución de un proceso que estaba pausado.',
  'SetThreadContext': 'Modifica los registros del procesador en un hilo (usado para redirigir la ejecución a código malicioso).',
  'LdrLoadDll': 'Función de bajo nivel para cargar librerías (evade algunos monitores de seguridad).',
  'RtlMoveMemory': 'Copia bloques de memoria (clave para mover código dañino a procesos inyectados).',
  'NtAllocateVirtualMemory': 'Versión de bajo nivel de VirtualAlloc (Native API) para reservar memoria.',
  'NtProtectVirtualMemory': 'Cambia permisos de memoria a nivel de kernel (usado para saltarse hooks).',
  'NtMapViewOfSection': 'Mapea una vista de una sección en la memoria de un proceso (usado en inyectores complejos).',
  'NtQueryInformationProcess': 'Obtiene detalles internos de un proceso (usado para detectar depuradores).',
  'NtCreateThreadEx': 'La forma más potente de crear hilos en procesos remotos (difícil de interceptar).'
};
// Exportar al objeto window para acceso global desde otros scripts
window.dictionary = dictionary;
window.sectionExplanations = sectionExplanations;
window.dllExplanations = dllExplanations;
window.funcExplanations = funcExplanations;
