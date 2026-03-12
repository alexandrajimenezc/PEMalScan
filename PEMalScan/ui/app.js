/* ────────────────────────────────────────────────────────────────────────
   app.js  —  PE MALWARE SCANNER UI
   Responsabilidades:
     1. Fetch de datos desde /api/results y /api/stats
     2. Renderizado de la lista de binarios con filtros y búsqueda
     3. Renderizado del detalle de un binario (DLLs + funciones colapsables)
     4. Renderizado de estadísticas globales con barras de frecuencia
   ──────────────────────────────────────────────────────────────────────── */

'use strict';

// ── Estado global ──────────────────────────────────────────────────────────
let allBinaries  = [];  // Array completo de BinaryInfo
let globalStats  = null; // Estadísticas globales
let activeFilter = 'all';
let selectedIdx  = -1;  // índice en allBinaries del binario seleccionado
let learnerMode  = false; // Modo aprendizaje activo

const $ = id => document.getElementById(id);

const searchEl      = $('search');
const binaryListEl  = $('binary-list');
const binaryCountEl = $('binary-count');
const detailEl      = $('detail');
const topDllsEl     = $('top-dlls');
const topFuncsEl    = $('top-funcs');
const topThreatsEl  = $('top-threats');
const headerMetaEl  = $('header-meta');

// ── Bootstrap ──────────────────────────────────────────────────────────────
(async () => {
  try {
    let results, stats;

    // Si estamos en VS Code, los datos se inyectan en window.PEMALSCAN_DATA
    if (window.PEMALSCAN_DATA) {
      results = window.PEMALSCAN_DATA;
      stats = {
        scanned_at: results.scanned_at,
        root: results.root,
        total_binaries: results.binaries ? results.binaries.length : 0,
        top_dlls: results.top_dlls || [],
        top_functions: results.top_functions || []
      };
    } else {
      // Cargamos en paralelo el resultado completo y las estadísticas (Modo Standalone)
      const [resultsRes, statsRes] = await Promise.all([
        fetch('/api/results'),
        fetch('/api/stats'),
      ]);

      if (!resultsRes.ok) throw new Error(await resultsRes.text());
      if (!statsRes.ok)   throw new Error(await statsRes.text());

      results = await resultsRes.json();
      stats = await statsRes.json();
    }

    globalStats = stats;
    allBinaries = results.binaries || [];
    
    // Heurística en el cliente para el panel de amenazas (Top 10 riesgo)
    globalStats.top_threats = allBinaries
      .filter(b => b.risk_score > 0)
      .sort((a,b) => b.risk_score - a.risk_score)
      .slice(0, 10)
      .map(b => ({ name: b.name, count: b.risk_score }));

    // Metadatos en el header
    const date = new Date(results.scanned_at).toLocaleString('es-ES');
    headerMetaEl.textContent =
      `${globalStats.total_binaries.toLocaleString()} binarios · escaneado ${date} · ${results.root}`;


    renderList();
    renderStats(globalStats);
  } catch (err) {
    detailEl.innerHTML = `
      <div class="detail-empty">
        <p style="color:#f87171">Error al cargar datos:<br>${err.message}</p>
        <p style="color:var(--muted);font-size:12px">Ejecuta primero: <code>go run . --scan</code></p>
      </div>`;
    headerMetaEl.textContent = 'Sin datos de cache';
  }
})();

// ── Filtros y búsqueda ─────────────────────────────────────────────────────
document.querySelectorAll('.filter-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    activeFilter = btn.dataset.filter;
    renderList();
  });
});

searchEl.addEventListener('input', renderList);

// ── renderList ────────────────────────────────────────────────────────────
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

    // Borde lateral según nivel de riesgo
    const riskColor = 
      binary.risk_level === 'CRITICAL' ? '#f87171' :
      binary.risk_level === 'HIGH'     ? '#fb923c' :
      binary.risk_level === 'MEDIUM'   ? '#fbbf24' : 'transparent';
    
    if (riskColor !== 'transparent') {
      li.style.borderLeft = `3px solid ${riskColor}`;
    }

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

    li.style.animationDelay = `${Math.min(i * 15, 300)}ms`;
    li.addEventListener('click', () => selectBinary(origIdx, li));
    binaryListEl.appendChild(li);
  });
}

// ── selectBinary ───────────────────────────────────────────────────────────
function selectBinary(idx, liEl) {
  document.querySelectorAll('.binary-item').forEach(el => el.classList.remove('active'));
  liEl.classList.add('active');
  selectedIdx = idx;
  renderDetail(allBinaries[idx]);
}

// ── renderDetail ───────────────────────────────────────────────────────────
function renderDetail(binary) {
  const importsCount  = binary.imports?.length ?? 0;
  const functionsTotal = binary.imports?.reduce((s, d) => s + (d.functions?.length ?? 0), 0) ?? 0;

  detailEl.innerHTML = `
    <div class="detail-header">
      <div style="display:flex; justify-content:space-between; align-items:flex-start; margin-bottom:16px">
          <div style="display:flex; align-items:center; gap:8px">
            <div class="detail-title">${escHtml(binary.name)}</div>
            <button class="research-btn" onclick="window.open('https://www.google.com/search?q=${encodeURIComponent(binary.name)}+malware+analysis+site:any.run+OR+site:joesandbox.com+OR+site:tria.ge', '_blank')" title="Buscar análisis en Google">🔍</button>
          </div>
          <div class="detail-path">${escHtml(binary.path)}</div>
          
          <div class="behavior-tags">
            ${(binary.behavior_tags ?? []).map(t => `<span class="b-tag">${t}</span>`).join('')}
            ${(!binary.behavior_tags?.length && binary.risk_score > 40) ? '<span class="b-tag" style="background:rgba(100,116,139,0.1);color:#94a3b8;border-color:rgba(100,116,139,0.2)">Generic Suspicious</span>' : ''}
          </div>
        </div>
        <div style="display:flex; flex-direction:column; align-items:flex-end; gap:8px">
          <div class="risk-badge risk-${binary.risk_level}">${binary.risk_level} (${binary.risk_score} pts)</div>
          <button class="research-btn" style="width:auto; padding:0 8px" onclick="exportReport(${allBinaries.indexOf(binary)})">📄 Exportar Reporte</button>
        </div>
      </div>
      
      <div class="detail-meta">
        <span class="tag">${binary.type.toUpperCase()}</span>
        <span class="tag">${importsCount} DLLs</span>
        <span class="tag">${functionsTotal.toLocaleString()} funciones</span>
        ${binary.is_microsoft ? '<span class="tag" style="background:rgba(34,197,94,0.1);color:#4ade80;border-color:rgba(34,197,94,0.3)">✓ Microsoft Windows</span>' : ''}
        ${binary.is_dotnet ? '<span class="tag" style="background:rgba(59,130,246,0.1);color:#60a5fa;border-color:rgba(59,130,246,0.3)">.NET Managed</span>' : ''}
        <span class="sig-badge ${binary.is_signed ? 'sig-signed' : 'sig-unsigned'}">
          ${binary.is_signed ? '✓ Firmado' : '⚠ Sin firma'}
        </span>
        <span class="badge ${binary.running ? 'running' : 'stopped'}">
          ${binary.running ? '▶ Corriendo' : '● Detenido'}
        </span>
      </div>

      ${learnerMode && binary.is_microsoft ? `
        <div class="learner-tip" style="margin-top:10px">
          💡 <b>Nota:</b> ${dictionary['Microsoft Binary']}
        </div>
      ` : ''}

      ${learnerMode && binary.is_dotnet ? `
        <div class="learner-tip" style="margin-top:10px; border-color: rgba(96,165,250,0.3); background: rgba(59,130,246,0.05)">
          💡 <b>Nota:</b> ${dictionary['Managed Code (.NET)']}
        </div>
      ` : ''}

      ${binary.imphash ? `
        <div class="imphash-box">
          <span>imphash: <span class="imphash-val" id="imphash-val">${binary.imphash}</span> 
          ${learnerMode ? `<span class="help-icon" onclick="showHelp('Imphash')">?</span>` : ''}</span>
          <div style="display:flex; gap:4px">
            <button class="copy-btn" onclick="window.open('https://www.virustotal.com/gui/search/${binary.imphash}', '_blank')" title="Buscar en VirusTotal">🔍</button>
            <button class="copy-btn" onclick="copyToClipboard('${binary.imphash}')" title="Copiar Imphash">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>
            </button>
          </div>
        </div>
      ` : ''}
    </div>

    <!-- Amenazas Detectadas -->
    ${binary.threat_combos?.length ? `
      <h3 class="section-title">
        <span class="section-icon">⚠</span> Heurística y Comportamiento
        ${learnerMode ? `<span class="help-icon" onclick="showHelp('Behavioral Indicators')">?</span>` : ''}
      </h3>
      ${binary.threat_combos.map(c => `
        <div class="threat-card">
          <div class="threat-header">
            <span class="threat-name">${escHtml(c.name)}</span>
            <span class="badge ${c.severity.toLowerCase()}">${c.severity}</span>
          </div>
          <div class="behavior-suggestion">Indica posible ${getSuggestion(c.name)}</div>
          <div class="threat-matched">
            ${c.matched.map(api => `<span class="api-tag" title="Función importada">${escHtml(api)}</span>`).join('')}
          </div>
        </div>
      `).join('')}
    ` : ''}

    <!-- Anomalías PE -->
    ${binary.pe_anomalies?.length ? `
      <h3 class="section-title">
        <span class="section-icon">⚲</span> Anomalías PE Header
        ${learnerMode ? `<span class="help-icon" onclick="showHelp('PE Anomalies')">?</span>` : ''}
      </h3>
      <div class="threat-card" style="border-color: rgba(251,191,36,0.2); background: rgba(251,191,36,0.05)">
        ${binary.pe_anomalies.map(a => `
          <div class="anomaly-item">
            <span>•</span> <span>${escHtml(a)}</span>
          </div>
        `).join('')}
      </div>
    ` : ''}

    <!-- Secciones y Entropía -->
    <h3 class="section-title">
      <span class="section-icon">▥</span> Secciones y Entropía
      ${learnerMode ? `<span class="help-icon" onclick="showHelp('Entropy')">?</span>` : ''}
    </h3>
    <table class="entropy-table">
      <thead>
        <tr><th>Sección ${learnerMode ? `<span class="help-icon" onclick="showHelp('Sections')" style="margin-left:5px">?</span>` : ''}</th><th>Tamaño</th><th>Entropía</th><th></th></tr>
      </thead>
      <tbody>
         ${(binary.sections ?? []).map(s => {
          const color = s.entropy > 7.2 ? '#f87171' : s.entropy > 6.0 ? '#fbbf24' : '#4ade80';
          const secDesc = (window.sectionExplanations || {})[s.name] || '';
          return `
            <tr>
              <td style="font-family:var(--mono)">
                ${escHtml(s.name)}
                ${learnerMode && secDesc ? `<div class="sec-desc">${secDesc}</div>` : ''}
              </td>
              <td>${(s.size/1024).toFixed(1)} KB</td>
              <td style="font-family:var(--mono)">${s.entropy.toFixed(3)}</td>
              <td>
                <div class="entropy-bar-bg">
                  <div class="entropy-bar-fill" style="width:${(s.entropy/8)*100}%; background:${color}"></div>
                </div>
              </td>
            </tr>
          `;
        }).join('')}
      </tbody>
    </table>

    <!-- Strings Sospechosas Categorizadas -->
     ${(binary.categorized_strings && Object.keys(binary.categorized_strings).length > 0) ? `
      <h3 class="section-title">
        <span class="section-icon">"</span> Análisis de Strings
        ${learnerMode ? `<span class="help-icon" onclick="showHelp('Masquerading')">?</span>` : ''}
      </h3>
      <div class="string-categories">
        ${Object.entries(binary.categorized_strings).map(([cat, strs]) => `
          <div class="string-cat-group">
            <div class="string-cat-title">${escHtml(cat)}</div>
            <div class="string-list">
              ${strs.map(s => `<div class="string-item">${escHtml(s)}</div>`).join('')}
            </div>
          </div>
        `).join('')}
      </div>
    ` : ''}

    <!-- Librerías Originales -->
    <h3 class="section-title">
      <span class="section-icon">⚙</span> Librerías Importadas
      ${learnerMode ? `<span class="help-icon" onclick="showHelp('DLL Side-Loading')">?</span>` : ''}
    </h3>
    <div id="dll-cards"></div>`;

  const cardsEl = document.getElementById('dll-cards');

  (binary.imports ?? []).forEach((dll, i) => {
    const card = document.createElement('div');
    card.className = 'dll-card';
    card.style.animationDelay = `${Math.min(i * 20, 400)}ms`;
    const dllLower = dll.name.toLowerCase();
    const explanation = (window.dllExplanations || {})[dllLower] || (window.funcExplanations || {})[dll.name] || '';
    
    card.innerHTML = `
      <div class="dll-card-header">
        <div style="flex:1; min-width:0">
          <span class="dll-name" title="${escHtml(dll.name)}">${escHtml(dll.name)}</span>
          ${learnerMode && explanation ? `<div class="dll-desc">${explanation}</div>` : ''}
        </div>
        <span class="dll-count">${dll.functions?.length ?? 0} fn</span>
        <svg class="dll-chevron" width="14" height="14" viewBox="0 0 24 24" fill="none"
             stroke="currentColor" stroke-width="2"><path d="m6 9 6 6 6-6"/></svg>
      </div>
      <div class="dll-functions">
        ${(dll.functions ?? []).map(fn => {
          const fnDesc = (window.funcExplanations || {})[fn];
          return `
            <div class="fn-item">
              <div class="fn-name">${escHtml(fn)}</div>
              ${learnerMode && fnDesc ? `<div class="fn-desc">${fnDesc}</div>` : ''}
            </div>`;
        }).join('')}
      </div>`;

    card.querySelector('.dll-card-header').addEventListener('click', () => {
      card.classList.toggle('open');
    });

    cardsEl.appendChild(card);
  });
}


function exportReport(idx) {
  const b = allBinaries[idx];
  let text = `REPORTE DE ANALISIS PE - ${b.name}\n`;
  text += `==========================================\n`;
  text += `Ruta: ${b.path}\n`;
  text += `Riesgo: ${b.risk_level} (${b.risk_score} pts)\n`;
  text += `Estado: ${b.status.toUpperCase()}\n`;
  text += `Firmado: ${b.is_signed ? 'SI' : 'NO'}\n`;
  text += `Microsoft: ${b.is_microsoft ? 'SI' : 'NO'}\n`;
  text += `Managed (.NET): ${b.is_dotnet ? 'SI' : 'NO'}\n`;
  text += `Imphash: ${b.imphash}\n\n`;
  
  text += `--- INDICADORES ---\n`;
  (b.behavior_tags || []).forEach(t => text += `- ${t}\n`);
  
  text += `\n--- STRINGS CATEGORIZADAS ---\n`;
  for (const [cat, strs] of Object.entries(b.categorized_strings || {})) {
    text += `[${cat}]\n`;
    strs.forEach(s => text += `  ${s}\n`);
  }
  
  const blob = new Blob([text], { type: 'text/plain' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `Reporte_${b.name.replace(/\./g, '_')}.txt`;
  a.click();
}

// ── renderStats ────────────────────────────────────────────────────────────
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
    const explanation = dllExplanations[nameLower] || funcExplanations[entry.name] || '';

    const li = document.createElement('li');
    li.className = 'stat-item';
    li.innerHTML = `
      <div class="stat-row">
        <div style="flex:1; min-width:0">
          <span class="stat-name" title="${escHtml(entry.name)}">${escHtml(entry.name)}</span>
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

// ── Helpers ────────────────────────────────────────────────────────────────
function escHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function getSuggestion(name) {
  const suggestions = {
    'Process Injection': 'inyección de código en otros procesos para evasión.',
    'Network Communication': 'exfiltración de datos o descarga de payloads.',
    'Keylogging / Hooking': 'robo de credenciales mediante el registro de teclas.',
    'Persistence (Registry/Service)': 'mecanismo para sobrevivir a reinicios del sistema.',
    'Screen Capture': 'espionaje visual del escritorio del usuario.',
    'Ransomware Primitives (File/Crypto)': 'cifrado masivo de archivos personales.',
    'Anti-Debug / Anti-VM': 'evasión de analistas o entornos de sandbox.'
  };
  return suggestions[name] || 'comportamiento sospechoso.';
}

function copyToClipboard(text) {
  navigator.clipboard.writeText(text).then(() => {
    // Podrías usar un toast pero un alert es simple para ahora
    console.log('Copiado:', text);
    const btn = event.currentTarget;
    const oldHtml = btn.innerHTML;
    btn.innerHTML = '✓';
    setTimeout(() => btn.innerHTML = oldHtml, 1000);
  }).catch(err => {
    console.error('Error al copiar:', err);
  });
}

function showHelp(key) {
  const dict = window.dictionary || (typeof dictionary !== 'undefined' ? dictionary : {});
  const text = dict[key] || 'No hay descripción disponible.';
  alert(`💡 ${key}\n\n${text}`);
}

function toggleLearnerMode() {
  learnerMode = !learnerMode;
  const btn = $('learner-toggle');
  if (btn) {
    if (learnerMode) {
      btn.classList.add('active');
      btn.innerHTML = '🎓 Modo Aprendizaje (ON)';
    } else {
      btn.classList.remove('active');
      btn.innerHTML = '🎓 Modo Aprendizaje (OFF)';
    }
  }
  if (selectedIdx !== -1) renderDetail(allBinaries[selectedIdx]);
  if (globalStats) renderStats(globalStats);
}

// listener en bootstrap
document.addEventListener('DOMContentLoaded', () => {
    document.getElementById('learner-toggle')?.addEventListener('click', toggleLearnerMode);
});
// Fallback en caso de que DOMContentLoaded ya haya pasado
if (document.readyState === "complete" || document.readyState === "interactive") {
    document.getElementById('learner-toggle')?.addEventListener('click', toggleLearnerMode);
}
