/* ────────────────────────────────────────────────────────────────────────
   app.js  —  PE MALWARE SCANNER UI (VS Code & Standalone)
   Responsabilidades:
     1. Gestión de datos (VS Code messaging o fetch API)
     2. Renderizado de lista, detalles y estadísticas
     3. Modo Aprendizaje y herramientas forensic (dorking, export)
   ──────────────────────────────────────────────────────────────────────── */

'use strict';

const vscode = typeof acquireVsCodeApi !== 'undefined' ? acquireVsCodeApi() : null;

// ── Estado global ──────────────────────────────────────────────────────────
let allBinaries  = [];  
let globalStats  = null; 
let activeFilter = 'all';
let selectedIdx  = -1;  
let learnerMode  = false; 

const $ = id => document.getElementById(id);

const searchEl      = $('search');
const binaryListEl  = $('binary-list');
const binaryCountEl = $('binary-count');
const detailEl      = $('detail');
const topDllsEl     = $('top-dlls');
const topFuncsEl    = $('top-funcs');
const topThreatsEl  = $('top-threats');
const headerMetaEl  = $('header-meta');

// Botones específicos de extensión
const scanBtn       = $('scan-btn');
const cancelBtn     = $('cancel-btn'); 
const clearCacheBtn  = $('clear-cache-btn'); 
const openExternallyBtn = $('open-externally-btn'); 
const stopServerBtn = $('stop-server-btn');

// ── Bootstrap ──────────────────────────────────────────────────────────────
(async () => {
  await loadData();
})();

async function loadData() {
  try {
    let results, stats;

    if (window.PEMALSCAN_DATA) {
      results = window.PEMALSCAN_DATA;
    } else {
      // Modo Standalone o Externo
      try {
        const [resultsRes, statsRes] = await Promise.all([
          fetch('/api/results'),
          fetch('/api/stats'),
        ]);
        if (resultsRes.ok) results = await resultsRes.json();
      } catch (e) {
        console.warn("No se pudo cargar desde API local.");
      }
    }

    if (!results || (!results.binaries && !results.isLarge)) {
        // En lugar de lanzar error, mostramos estado inicial de "Listo para escanear"
        detailEl.innerHTML = `
          <div class="detail-empty">
            <svg width="64" height="64" viewBox="0 0 64 64" fill="none">
              <rect width="64" height="64" rx="16" fill="#1e1e2e"/>
              <path d="M32 16v32M16 32h32" stroke="#6366f1" stroke-width="2.5" stroke-linecap="round"/>
            </svg>
            <p style="font-size: 16px; font-weight: 500; color: var(--text)">Listo para Escanear</p>
            <p style="color:var(--muted); font-size:12px; max-width: 300px; text-align: center;">Selecciona una carpeta o lanza un escaneo para empezar a analizar binarios.</p>
          </div>`;
        headerMetaEl.textContent = 'Sin datos de escaneo';
        return;
    }

    if (results.isLarge && openExternallyBtn) {
        openExternallyBtn.style.display = 'inline-flex';
        if (stopServerBtn) stopServerBtn.style.display = 'inline-flex';
    }

    allBinaries = results.binaries || [];
    globalStats = {
      scanned_at: results.scanned_at,
      root: results.root,
      total_binaries: allBinaries.length,
      top_dlls: results.top_dlls || [],
      top_functions: results.top_functions || []
    };
    
    // Heurística de amenazas para el panel lateral
    globalStats.top_threats = allBinaries
      .filter(b => b.risk_score > 0)
      .sort((a,b) => b.risk_score - a.risk_score)
      .slice(0, 10)
      .map(b => ({ name: b.name, count: b.risk_score }));

    const dateStr = results.scanned_at ? new Date(results.scanned_at).toLocaleString('es-ES') : "Desconocido";
    headerMetaEl.textContent =
      `${globalStats.total_binaries.toLocaleString()} binarios · escaneado: ${dateStr} · ${results.root || 'Cargado'}`;

    renderList();
    renderStats(globalStats);
  } catch (err) {
    let errorMsg = err.message;
    detailEl.innerHTML = `
      <div class="detail-empty">
        <p style="color:#f87171; font-weight:600">⚠ ${errorMsg}</p>
        <p style="color:var(--muted);font-size:12px; margin-top: 10px;">${openExternallyBtn && openExternallyBtn.style.display !== 'none' ? 'Use el botón de arriba para ver los resultados en el navegador.' : 'Ejecute un escaneo para visualizar resultados.'}</p>
      </div>`;
    headerMetaEl.textContent = 'Pendiente de datos';
  }
}

// ── Eventos de Mensajería (VS Code) ────────────────────────────────────────
window.addEventListener('message', event => {
  const message = event.data;
  switch (message.command) {
    case 'scanFinished':
      resetScanButton();
      // En la extensión, esto disparará una recarga técnica del webview
      break;
    case 'scanFailed':
      resetScanButton();
      alert('Error: ' + message.error);
      break;
  }
});

function resetScanButton() {
  if (scanBtn) {
    scanBtn.classList.remove('loading');
    scanBtn.disabled = false;
    const btnText = scanBtn.querySelector('.btn-text');
    if (btnText) btnText.textContent = "Lanzar Escaneo";
  }
  if (cancelBtn) cancelBtn.style.display = 'none';
}

// ── Handlers de UI ──────────────────────────────────────────────────────────
if (scanBtn) {
  scanBtn.addEventListener('click', () => {
    if (vscode) {
      scanBtn.classList.add('loading');
      scanBtn.disabled = true;
      const btnText = scanBtn.querySelector('.btn-text');
      if (btnText) btnText.textContent = "Escaneando...";
      if (cancelBtn) cancelBtn.style.display = 'inline-flex';
      vscode.postMessage({ command: 'startScan' });
    }
  });
}

if (cancelBtn) {
  cancelBtn.addEventListener('click', () => {
    if (vscode) vscode.postMessage({ command: 'cancelScan' });
  });
}

if (clearCacheBtn) {
  clearCacheBtn.addEventListener('click', async () => {
    const msg = 'Para limpiar los datos de forma segura, borra el contenido de la carpeta "cache" en la raíz de la extensión y reinicia el escáner.';
    if (vscode) {
        vscode.postMessage({ command: 'clearCache' });
        alert(msg);
    } else {
        alert(msg);
    }
  });
}

if (openExternallyBtn) {
    openExternallyBtn.addEventListener('click', () => {
        if (vscode) {
            vscode.postMessage({ command: 'openExternally' });
            if (stopServerBtn) stopServerBtn.style.display = 'inline-flex';
        }
    });
}

if (stopServerBtn) {
    stopServerBtn.addEventListener('click', () => {
        if (vscode) {
            vscode.postMessage({ command: 'stopServer' });
            stopServerBtn.style.display = 'none';
        }
    });
}

if (searchEl) searchEl.addEventListener('input', renderList);

document.querySelectorAll('.filter-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    activeFilter = btn.dataset.filter;
    renderList();
  });
});

// ── Renderizado de Lista ──────────────────────────────────────────────────
function renderList() {
  const query = searchEl.value.toLowerCase().trim();
  const filtered = allBinaries.filter(b => {
    const matchSearch  = !query || b.name.toLowerCase().includes(query);
    const matchFilter  =
      activeFilter === 'all'      ? true :
      activeFilter === 'running'  ? b.running :
      activeFilter === 'highrisk' ? (b.risk_score > 50) :
      b.type === activeFilter;
    return matchSearch && matchFilter;
  });

  binaryCountEl.textContent = `${filtered.length.toLocaleString()} binarios`;
  binaryListEl.innerHTML = '';

  filtered.forEach((binary, i) => {
    const li = document.createElement('li');
    li.className = 'binary-item';
    const origIdx = allBinaries.indexOf(binary);
    if (origIdx === selectedIdx) li.classList.add('active');

    const riskColor = 
      binary.risk_level === 'CRITICAL' ? '#f87171' :
      binary.risk_level === 'HIGH'     ? '#fb923c' :
      binary.risk_level === 'MEDIUM'   ? '#fbbf24' : 'transparent';
    
    if (riskColor !== 'transparent') li.style.borderLeft = `3px solid ${riskColor}`;

    li.innerHTML = `
      <div class="bi-icon ${binary.type}">${binary.type.toUpperCase()}</div>
      <div class="bi-info">
        <div style="display:flex; align-items:center; gap:6px">
          <div class="bi-name" title="${binary.name}">${binary.name}</div>
          ${binary.status === 'new' ? '<span class="diff-badge new">NUEVO</span>' : ''}
          ${binary.status === 'modified' ? '<span class="diff-badge mod">MODIFICADO</span>' : ''}
        </div>
        <div class="bi-sub">${binary.imports?.length ?? 0} librerías · ${binary.risk_level}</div>
      </div>
      <span class="badge ${binary.running ? 'running' : 'stopped'}">
        ${binary.running ? '▶ Activo' : '● Parado'}
      </span>`;

    li.addEventListener('click', () => {
        document.querySelectorAll('.binary-item').forEach(el => el.classList.remove('active'));
        li.classList.add('active');
        selectedIdx = origIdx;
        renderDetail(binary);
    });
    binaryListEl.appendChild(li);
  });
}

// ── Renderizado de Detalle (Completo Forensic) ───────────────────────────
function renderDetail(binary) {
  const importsCount  = binary.imports?.length ?? 0;
  const functionsTotal = binary.imports?.reduce((s, d) => s + (d.functions?.length ?? 0), 0) ?? 0;

  detailEl.innerHTML = `
    <div class="detail-header">
      <div style="display:flex; justify-content:space-between; align-items:flex-start; margin-bottom:16px; gap: 12px;">
          <div style="display:flex; align-items:center; gap:8px; min-width:0; flex:1">
            <div class="detail-title" style="word-break: break-all; white-space: normal;">${escHtml(binary.name)}</div>
            <button class="research-btn" onclick="window.open('https://www.google.com/search?q=${encodeURIComponent(binary.name)}+malware+analysis+site:any.run+OR+site:joesandbox.com+OR+site:tria.ge', '_blank')" title="Buscar dorks de malware">🔍</button>
          </div>
          <div class="risk-badge risk-${binary.risk_level}">${binary.risk_level} (${binary.risk_score} pts)</div>
      </div>
      <div class="detail-path" style="word-break: break-all; opacity: 0.7; margin-bottom: 20px; font-size: 11px; font-family: var(--mono);">${escHtml(binary.path)}</div>
      
      <div class="detail-meta">
        <span class="tag">${binary.type.toUpperCase()}</span>
        <span class="tag">${importsCount} DLLs</span>
        <span class="tag">${functionsTotal.toLocaleString()} funciones</span>
        ${binary.is_microsoft ? '<span class="tag" style="background:rgba(34,197,94,0.1);color:#4ade80;border-color:rgba(34,197,94,0.3)">✓ Microsoft</span>' : ''}
        ${binary.is_signed ? '<span class="tag green-tint">✓ Firmado</span>' : '<span class="tag red-tint">⚠ Sin firma</span>'}
        <button class="research-btn" style="width:auto; padding:0 12px; height:28px" onclick="exportReport(${allBinaries.indexOf(binary)})">📄 Reporte</button>
      </div>

      ${learnerMode && binary.is_microsoft ? `
        <div class="learner-tip" style="margin-top:12px">
          💡 <b>Educativo:</b> ${(window.dictionary || {})['Microsoft Binary'] || 'Este archivo pertenece a componentes legítimos de Microsoft Windows.'}
        </div>
      ` : ''}

      ${binary.imphash ? `
        <div class="imphash-box">
          <span>imphash: <span class="imphash-val">${binary.imphash}</span> 
          ${learnerMode ? `<span class="help-icon" style="cursor:help; margin-left:4px" onclick="showHelp('Imphash')">?</span>` : ''}</span>
          <div style="display:flex; gap:6px">
            <button class="copy-btn" onclick="window.open('https://www.virustotal.com/gui/search/${binary.imphash}', '_blank')" title="VT Search">🔍</button>
            <button class="copy-btn" onclick="copyToClipboard('${binary.imphash}')">📋</button>
          </div>
        </div>
      ` : ''}
    </div>

    <!-- Indicadores de Comportamiento (Heurística) -->
    ${binary.threat_combos?.length ? `
      <h3 class="section-title">
        <span class="section-icon">⚠</span> Heurística y Comportamiento
        ${learnerMode ? `<span class="help-icon" style="cursor:help; margin-left:4px" onclick="showHelp('Behavioral Indicators')">?</span>` : ''}
      </h3>
      ${binary.threat_combos.map(c => `
        <div class="threat-card">
          <div class="threat-header">
            <span class="threat-name">${escHtml(c.name)}</span>
            <span class="badge ${c.severity.toLowerCase()}">${c.severity}</span>
          </div>
          <div class="threat-matched">
            ${c.matched.map(api => `<span class="api-tag">${escHtml(api)}</span>`).join('')}
          </div>
        </div>
      `).join('')}
    ` : ''}

    <!-- Anomalías -->
    ${binary.pe_anomalies?.length ? `
      <h3 class="section-title">
        <span class="section-icon">⚲</span> Anomalías Estructurales
        ${learnerMode ? `<span class="help-icon" style="cursor:help; margin-left:4px" onclick="showHelp('PE Anomalies')">?</span>` : ''}
      </h3>
      <div class="threat-card" style="border-color: rgba(251,191,36,0.3); background: rgba(251,191,36,0.05)">
        ${binary.pe_anomalies.map(a => `<div class="anomaly-item"><span>•</span> ${escHtml(a)}</div>`).join('')}
      </div>
    ` : ''}

    <!-- Secciones y Entropía -->
    <h3 class="section-title">
      <span class="section-icon">▥</span> Secciones y Entropía
      ${learnerMode ? `<span class="help-icon" style="cursor:help; margin-left:4px" onclick="showHelp('Entropy')">?</span>` : ''}
    </h3>
    <table class="entropy-table">
      <thead>
        <tr><th>Sección</th><th>Tamaño</th><th>Entropía</th><th></th></tr>
      </thead>
      <tbody>
         ${(binary.sections ?? []).map(s => {
          const color = s.entropy > 7.2 ? '#f87171' : s.entropy > 6.0 ? '#fbbf24' : '#4ade80';
          const secDesc = (learnerMode && window.sectionExplanations) ? window.sectionExplanations[s.name] : '';
          return `
            <tr>
              <td style="font-family:var(--mono)">
                ${escHtml(s.name)}
                ${secDesc ? `<div class="sec-desc">${secDesc}</div>` : ''}
              </td>
              <td>${(s.size/1024).toFixed(1)} KB</td>
              <td>${s.entropy.toFixed(3)}</td>
              <td>
                <div class="entropy-bar-bg"><div class="entropy-bar-fill" style="width:${(s.entropy/8)*100}%; background:${color}"></div></div>
              </td>
            </tr>`;
        }).join('')}
      </tbody>
    </table>
    
    <!-- Strings Sospechosas Categorizadas -->
    ${(binary.categorized_strings && Object.keys(binary.categorized_strings).length > 0) ? `
      <h3 class="section-title">
        <span class="section-icon">"</span> Análisis de Strings
        ${learnerMode ? `<span class="help-icon" style="cursor:help; margin-left:4px" onclick="showHelp('Masquerading')">?</span>` : ''}
      </h3>
      <div class="string-categories">
        ${Object.entries(binary.categorized_strings).map(([cat, strs]) => `
          <div class="string-cat-group">
            <div class="string-cat-name">${cat}</div>
            <div class="string-list">
              ${strs.map(s => `<div class="string-item" title="${escHtml(s)}">${escHtml(s)}</div>`).join('')}
            </div>
          </div>
        `).join('')}
      </div>
    ` : ''}

    <h3 class="section-title">
      <span class="section-icon">⚙</span> Librerías Importadas
      ${learnerMode ? `<span class="help-icon" style="cursor:help; margin-left:4px" onclick="showHelp('DLL Side-Loading')">?</span>` : ''}
    </h3>
    <div id="dll-cards"></div>`;

  const cardsEl = $('dll-cards');
  (binary.imports ?? []).forEach((dll, i) => {
    const card = document.createElement('div');
    card.className = 'dll-card';
    card.style.animationDelay = `${Math.min(i * 20, 300)}ms`;
    const explanation = (learnerMode && window.dllExplanations) ? (window.dllExplanations[dll.name.toLowerCase()] || window.funcExplanations[dll.name]) : '';
    
    card.innerHTML = `
      <div class="dll-card-header">
        <div style="flex:1; min-width:0">
          <span class="dll-name">${escHtml(dll.name)}</span>
          ${explanation ? `<div class="dll-desc">${explanation}</div>` : ''}
        </div>
        <span class="dll-count">${dll.functions?.length ?? 0} fn</span>
        <svg class="dll-chevron" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="m6 9 6 6 6-6"/></svg>
      </div>
      <div class="dll-functions">
        ${(dll.functions ?? []).map(fn => {
          const fnDesc = (learnerMode && window.funcExplanations) ? window.funcExplanations[fn] : '';
          return `
            <div class="fn-item">
              <div class="fn-name">${escHtml(fn)}</div>
              ${fnDesc ? `<div class="fn-desc" style="display:block">${fnDesc}</div>` : ''}
            </div>`;
        }).join('')}
      </div>`;

    card.querySelector('.dll-card-header').addEventListener('click', () => card.classList.toggle('open'));
    cardsEl.appendChild(card);
  });
}

function renderStats(stats) {
  renderFreqList(topDllsEl,    stats.top_dlls  ?? [], '#6366f1', '#8b5cf6');
  renderFreqList(topThreatsEl, stats.top_threats ?? [], '#ef4444', '#f87171');
  renderFreqList(topFuncsEl,   stats.top_functions ?? [], '#8b5cf6', '#a78bfa');
}

function renderFreqList(ulEl, entries, c1, c2) {
  if (!entries.length) {
    ulEl.innerHTML = `<li style="color:var(--muted);font-size:12px">Sin datos</li>`;
    return;
  }
  const max = entries[0].count;
  ulEl.innerHTML = '';
  entries.forEach(entry => {
    const pct = Math.round((entry.count / max) * 100);
    const nameLower = entry.name.toLowerCase();
    const explanation = (window.dllExplanations || {})[nameLower] || (window.funcExplanations || {})[entry.name] || '';

    const li = document.createElement('li');
    li.className = 'stat-item';
    li.innerHTML = `
      <div class="stat-row">
        <div style="flex:1; min-width:0">
          <span class="stat-name">${escHtml(entry.name)}</span>
          ${learnerMode && explanation ? `<div class="stat-desc" style="display:block">${explanation}</div>` : ''}
        </div>
        <span class="stat-count" style="color:${c1}">${entry.count.toLocaleString()}</span>
      </div>
      <div class="stat-bar-bg">
        <div class="stat-bar-fill" style="width:${pct}%; background:linear-gradient(90deg,${c1},${c2})"></div>
      </div>`;
    ulEl.appendChild(li);
  });
}

function exportReport(idx) {
    const b = allBinaries[idx];
    let text = `REPORTE DE ANALISIS PE - ${b.name}\n`;
    text += `==========================================\n`;
    text += `Ruta: ${b.path}\n`;
    text += `Riesgo: ${b.risk_level} (${b.risk_score} pts)\n`;
    text += `Estado: ${(b.status || 'NEW').toUpperCase()}\n`;
    text += `Firmado: ${b.is_signed ? 'SI' : 'NO'}\n`;
    text += `Microsoft: ${b.is_microsoft ? 'SI' : 'NO'}\n`;
    text += `Managed (.NET): ${b.is_dotnet ? 'SI' : 'NO'}\n`;
    text += `Imphash: ${b.imphash || 'N/A'}\n\n`;
    
    // Heurística / Indicadores
    const combos = b.threat_combos || [];
    const tags = b.behavior_tags || [];
    if (combos.length > 0 || tags.length > 0) {
        text += `--- INDICADORES ---\n`;
        combos.forEach(c => {
            text += `- [${c.severity}] ${c.name}: ${c.matched.join(', ')}\n`;
        });
        tags.forEach(t => text += `- ${t}\n`);
        text += `\n`;
    }

    // Anomalías
    const anomalies = b.pe_anomalies || [];
    if (anomalies.length > 0) {
        text += `--- ANOMALIAS ESTRUCTURALES ---\n`;
        anomalies.forEach(a => text += `- ${a}\n`);
        text += `\n`;
    }
    
    // Strings
    const cats = b.categorized_strings || {};
    if (Object.keys(cats).length > 0) {
        text += `--- STRINGS CATEGORIZADAS ---\n`;
        for (const [cat, strs] of Object.entries(cats)) {
            text += `[${cat}]\n`;
            strs.forEach(s => text += `  ${s}\n`);
        }
    }
    
    text += `\nGenerated by PE Malware Scanner (VS Code Extension)`;

    const blob = new Blob([text], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `Reporte_${b.name.replace(/\./g, '_')}.txt`;
    a.click();
}

function toggleLearnerMode() {
  learnerMode = !learnerMode;
  const btn = $('learner-toggle');
  if (btn) {
    const btnText = btn.querySelector('.btn-text');
    if (btnText) btnText.textContent = learnerMode ? 'Modo Aprendizaje (ON)' : 'Modo Aprendizaje (OFF)';
    btn.classList.toggle('active', learnerMode);
  }
  if (selectedIdx !== -1) renderDetail(allBinaries[selectedIdx]);
  if (globalStats) renderStats(globalStats);
}

function copyToClipboard(text) {
  navigator.clipboard.writeText(text).then(() => {
    console.log('Copiado info');
  });
}

function showHelp(key) {
  const dict = window.dictionary || (typeof dictionary !== 'undefined' ? dictionary : {});
  const text = dict[key] || 'No hay descripción disponible.';
  alert(`💡 ${key}\n\n${text}`);
}

function escHtml(str) {
  return String(str || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

document.addEventListener('DOMContentLoaded', () => {
    $('learner-toggle')?.addEventListener('click', toggleLearnerMode);
});
if (document.readyState === "complete" || document.readyState === "interactive") {
    $('learner-toggle')?.addEventListener('click', toggleLearnerMode);
}
