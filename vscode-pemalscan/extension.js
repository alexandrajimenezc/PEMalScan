const vscode = require('vscode');
const path = require('path');
const { exec } = require('child_process');
const fs = require('fs');
const http = require('http');

/**
 * @param {vscode.ExtensionContext} context
 */
function activate(context) {
	console.log('PEMalScan extension is now active!');
	vscode.window.showInformationMessage(`PEMalScan Activo en: ${context.extensionPath}`);

	let currentScanProcess = null;
	let localServer = null;

	// Crear canal de salida para logs
	const outputChannel = vscode.window.createOutputChannel("PEMalScan Scanner");

	// Comando: Detener Servidor Externo
	let stopServerCommand = vscode.commands.registerCommand('pemalscan.stopServer', () => {
		if (localServer) {
			localServer.close();
			localServer = null;
			outputChannel.appendLine("[INFO] Servidor externo detenido.");
			vscode.window.showInformationMessage('Servidor PEMalScan detenido correctamente.');
		} else {
			vscode.window.showWarningMessage('No hay ningún servidor externo en ejecución.');
		}
	});

	// Comando: Abrir en Navegador Externo
	let openExternallyCommand = vscode.commands.registerCommand('pemalscan.openExternally', async () => {
		outputChannel.appendLine("[INFO] Solicitud de apertura en navegador externo recibida.");
		if (localServer) {
			const address = localServer.address();
			outputChannel.appendLine(`[INFO] Servidor ya activo en puerto ${address.port}. Reabriendo...`);
			vscode.env.openExternal(vscode.Uri.parse(`http://localhost:${address.port}`));
			return;
		}

		localServer = http.createServer((req, res) => {
			const uiPath = path.join(context.extensionPath, 'ui');
			const cachePath = path.join(context.extensionPath, 'cache');
			
			let filePath = '';
			let contentType = 'text/plain';

			const url = req.url.split('?')[0]; // Limpiar query params

			if (url === '/' || url === '/index.html') {
				filePath = path.join(uiPath, 'index.html');
				contentType = 'text/html; charset=utf-8';
				
				if (fs.existsSync(filePath)) {
					let content = fs.readFileSync(filePath, 'utf8');
					let resultsData = '{}';
					try {
						const resultsPath = path.join(cachePath, 'scan_result.json');
						if (fs.existsSync(resultsPath)) resultsData = fs.readFileSync(resultsPath, 'utf8');
					} catch(e) {}
					
					const injection = `<script>window.PEMALSCAN_DATA = ${resultsData || '{}'};</script>`;
					content = content.replace('</head>', `${injection}</head>`);
					
					res.writeHead(200, { 'Content-Type': contentType });
					res.end(content);
					return;
				}
			} else if (url === '/style.css') {
				filePath = path.join(uiPath, 'style.css');
				contentType = 'text/css';
			} else if (url === '/app.js') {
				filePath = path.join(uiPath, 'app.js');
				contentType = 'application/javascript';
			} else if (url === '/js/explanations.js') {
				filePath = path.join(uiPath, 'js', 'explanations.js');
				contentType = 'application/javascript';
			} else if (url.endsWith('.png')) {
				filePath = path.join(uiPath, 'icon.png');
				contentType = 'image/png';
			} else if (url.endsWith('.woff2')) {
				contentType = 'font/woff2';
				filePath = url.startsWith('/ui/') ? path.join(context.extensionPath, url) : path.join(uiPath, url);
			} else if (url.endsWith('.ttf')) {
				contentType = 'font/ttf';
				filePath = url.startsWith('/ui/') ? path.join(context.extensionPath, url) : path.join(uiPath, url);
			}
			if (filePath && fs.existsSync(filePath)) {
				res.writeHead(200, { 'Content-Type': contentType });
				res.end(fs.readFileSync(filePath));
			} else {
				res.writeHead(404);
				res.end();
			}
		});

		localServer.listen(0, 'localhost', () => {
			const port = localServer.address().port;
			vscode.window.showInformationMessage(`Servidor PEMalScan listo. Abriendo navegador...`, 'Detener Servidor').then(selection => {
				if (selection === 'Detener Servidor') {
					vscode.commands.executeCommand('pemalscan.stopServer');
				}
			});
			vscode.env.openExternal(vscode.Uri.parse(`http://localhost:${port}`));
		});
	});


	// Comando: Escanear Carpeta
	let scanCommand = vscode.commands.registerCommand('pemalscan.scanFolder', async (uri) => {
		let targetPath = uri ? uri.fsPath : (vscode.workspace.workspaceFolders ? vscode.workspace.workspaceFolders[0].uri.fsPath : null);
		
		if (!targetPath) {
			const options = {
				canSelectMany: false,
				openLabel: 'Seleccionar carpeta para escanear',
				canSelectFiles: false,
				canSelectFolders: true
			};

			const folderUri = await vscode.window.showOpenDialog(options);
			if (folderUri && folderUri[0]) {
				targetPath = folderUri[0].fsPath;
			}
		}

		if (!targetPath) return;

		if (currentScanProcess) {
			vscode.window.showWarningMessage('Ya hay un escaneo en curso.');
			return;
		}

		outputChannel.clear();
		outputChannel.appendLine(`[INFO] Iniciando escaneo en: ${targetPath}`);
		outputChannel.show(true);

		return await vscode.window.withProgress({
			location: vscode.ProgressLocation.Notification,
			title: `PEMalScan: Escaneando ${path.basename(targetPath)}...`,
			cancellable: true
		}, async (progress, token) => {
			return new Promise((resolve, reject) => {
				const { spawn } = require('child_process');
				const exePath = path.join(context.extensionPath, 'PEMalScan.exe');
				
				outputChannel.appendLine(`[DEBUG] Lanzando: "${exePath}" --scan --root "${targetPath}"`);
				
				// Usamos spawn directo sin shell para evitar problemas con rutas con espacios en Windows
				currentScanProcess = spawn(exePath, ["--scan", "--root", targetPath], { 
					cwd: context.extensionPath
				});

				currentScanProcess.stdout.on('data', (data) => {
					outputChannel.append(data.toString());
				});

				currentScanProcess.stderr.on('data', (data) => {
					outputChannel.append(data.toString());
				});

				currentScanProcess.on('error', (err) => {
					outputChannel.appendLine(`[FATAL] Error al lanzar proceso: ${err.message}`);
					vscode.window.showErrorMessage(`No se pudo iniciar el escáner: ${err.message}`);
					currentScanProcess = null;
					reject(err);
				});

				currentScanProcess.on('close', (code) => {
					currentScanProcess = null;
					outputChannel.appendLine(`[INFO] Escáner finalizado con código: ${code}`);
					
					if (code === 0) {
						const resultsPath = path.join(context.extensionPath, 'cache', 'scan_result.json');
						if (fs.existsSync(resultsPath)) {
							const stats = fs.statSync(resultsPath);
							if (stats.size > 50 * 1024 * 1024) {
								vscode.window.showInformationMessage(
									`Escaneo finalizado (${(stats.size / 1024 / 1024).toFixed(1)}MB). Los resultados son grandes para VS Code.`,
									'Abrir en Navegador'
								).then(selection => {
									if (selection === 'Abrir en Navegador') {
										vscode.commands.executeCommand('pemalscan.openExternally');
									}
								});
							} else {
								vscode.window.showInformationMessage('Escaneo de PEMalScan completado con éxito.');
							}
						} else {
							vscode.window.showInformationMessage('Escaneo finalizado, pero no se encontró el archivo de resultados.');
						}
						resolve();
					} else {
						if (token.isCancellationRequested) {
							vscode.window.showInformationMessage('Escaneo detenido por el usuario.');
							resolve();
						} else {
							vscode.window.showErrorMessage(`El escáner terminó con error (Código ${code}). Revisa la pestaña de Output.`);
							reject(new Error(`Exit code ${code}`));
						}
					}
				});

				token.onCancellationRequested(() => {
					if (currentScanProcess) {
						outputChannel.appendLine("[INFO] Solicitando cancelación...");
						currentScanProcess.kill();
					}
				});
			});
		});
	});

	// Comando: Detener Escaneo
	let cancelScanCommand = vscode.commands.registerCommand('pemalscan.cancelScan', () => {
		if (currentScanProcess) {
			currentScanProcess.kill();
			currentScanProcess = null;
			vscode.window.showInformationMessage('Proceso de escaneo detenido.');
		}
	});

	// Comando: Borrar Cache
	let clearCacheCommand = vscode.commands.registerCommand('pemalscan.clearCache', async () => {
		const cachePath = path.join(context.extensionPath, 'cache');
		vscode.window.showInformationMessage(`Para limpiar la caché manualmente, borra los archivos en: ${cachePath}`);
	});

	// Comando: Abrir Dashboard
	let dashboardCommand = vscode.commands.registerCommand('pemalscan.openDashboard', () => {
		const panel = vscode.window.createWebviewPanel(
			'pemalscanDashboard',
			'PEMalScan Dashboard',
			vscode.ViewColumn.One,
			{
				enableScripts: true,
				localResourceRoots: [
					vscode.Uri.file(path.join(context.extensionPath, 'ui')),
					vscode.Uri.file(path.join(context.extensionPath, 'cache'))
				]
			}
		);

		// Manejar mensajes desde la WebView
		panel.webview.onDidReceiveMessage(async message => {
			if (message.command === 'startScan') {
				try {
					await vscode.commands.executeCommand('pemalscan.scanFolder');
					// Enviar mensaje de éxito para recargar localmente o refrescar todo el panel
					panel.webview.postMessage({ command: 'scanFinished' });
					panel.webview.html = getWebviewContent(panel.webview, context, outputChannel);
				} catch (err) {
					panel.webview.postMessage({ command: 'scanFailed', error: err.message });
				}
			} else if (message.command === 'cancelScan') {
				vscode.commands.executeCommand('pemalscan.cancelScan');
				panel.webview.postMessage({ command: 'scanCancelled' });
			} else if (message.command === 'stopServer') {
				await vscode.commands.executeCommand('pemalscan.stopServer');
			} else if (message.command === 'clearCache') {
				await vscode.commands.executeCommand('pemalscan.clearCache');
				panel.webview.html = getWebviewContent(panel.webview, context, outputChannel);
			} else if (message.command === 'openExternally') {
				vscode.commands.executeCommand('pemalscan.openExternally');
			}
		});

		panel.webview.html = getWebviewContent(panel.webview, context, outputChannel);
	});


	context.subscriptions.push(scanCommand, cancelScanCommand, clearCacheCommand, openExternallyCommand, stopServerCommand, dashboardCommand);
}

function getWebviewContent(webview, context, outputChannel) {
	const uiPath = path.join(context.extensionPath, 'ui');
	const cachePath = path.join(context.extensionPath, 'cache');


	// Convertir rutas locales a URIs de WebView
	const styleUri = webview.asWebviewUri(vscode.Uri.file(path.join(uiPath, 'style.css')));
	const appJsUri = webview.asWebviewUri(vscode.Uri.file(path.join(uiPath, 'app.js')));
	const explanationsJsUri = webview.asWebviewUri(vscode.Uri.file(path.join(uiPath, 'js', 'explanations.js')));

	// Cargar el JSON de resultados
	let resultsData = '{}';
	try {
		const resultsPath = path.join(cachePath, 'scan_result.json');
		outputChannel.appendLine(`[DEBUG] Buscando cache en: ${resultsPath}`);
		
		if (fs.existsSync(resultsPath)) {
			const stats = fs.statSync(resultsPath);
			outputChannel.appendLine(`[DEBUG] Cache encontrada: ${stats.size} bytes`);
			
			// Si el archivo es mayor a 20MB (ajustado), avisar pero no inyectar (ofrecer abrir afuera)
			if (stats.size > 20 * 1024 * 1024) {
				outputChannel.appendLine('[WARN] Archivo demasiado grande, enviando stub isLarge.');
				resultsData = JSON.stringify({ 
					error: "Resultados muy pesados para VS Code. Use el botón superior para verlos en el navegador.",
					isLarge: true,
					scanned_at: new Date().toISOString() 
				});
			} else {
				const raw = fs.readFileSync(resultsPath, 'utf8').trim();
				resultsData = raw || '{}';
			}
		} else {
			outputChannel.appendLine('[DEBUG] No se encontró archivo de cache previo.');
		}
	} catch (err) {
		outputChannel.appendLine(`[ERROR] Leyendo cache: ${err.message}`);
	}


	// Inyectar script para que la UI use los datos locales en lugar de fetch
	return `
		<!DOCTYPE html>
		<html lang="es">
		<head>
			<meta charset="UTF-8">
			<meta name="viewport" content="width=device-width, initial-scale=1.0">
			<title>PEMalScan Dashboard</title>
			<link rel="stylesheet" href="${styleUri}">
			<script>
				// INTERCEPTOR DE DATOS PARA VSCODE
				window.PEMALSCAN_DATA = ${resultsData};
				
				// Mock de fetch para que app.js funcione sin cambios mínimos
				const originalFetch = window.fetch;
				window.fetch = async (url) => {
					if (url === '/api/results') {
						return {
							ok: true,
							json: async () => window.PEMALSCAN_DATA
						};
					}
					if (url === '/api/stats') {
						// Generar stats básicas al vuelo si no están en el JSON
						const data = window.PEMALSCAN_DATA;
						return {
							ok: true,
							json: async () => ({
								scanned_at: data.scanned_at,
								root: data.root,
								total_binaries: data.binaries ? data.binaries.length : 0,
								top_dlls: data.top_dlls || [],
								top_functions: data.top_functions || []
							})
						};
					}
					return originalFetch(url);
				};
			</script>
		</head>
		<body>
			<!-- El contenido de index.html se inyecta procesado para evitar anidamiento de tags -->
			${(() => {
				const rawHtml = fs.readFileSync(path.join(uiPath, 'index.html'), 'utf8');
				// Extraer solo el contenido dentro de <body>...</body> si existe
				const bodyMatch = rawHtml.match(/<body[^>]*>([\s\S]*)<\/body>/i);
				let bodyContent = bodyMatch ? bodyMatch[1] : rawHtml;
				
				// Limpiar scripts y estilos originales que inyectamos manualmente
				return bodyContent
					.replace(/<link rel="stylesheet" href="style.css" ?\/?>/gi, '')
					.replace(/<script src="js\/explanations.js"><\/script>/gi, '')
					.replace(/<script src="app.js"><\/script>/gi, '');
			})()}
			<script src="${explanationsJsUri}"></script>
			<script src="${appJsUri}"></script>
		</body>
		</html>
	`;
}

function deactivate() {}

module.exports = {
	activate,
	deactivate
}
