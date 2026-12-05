/**
 * SecureDeck — aplicativo de bandeja do sistema (Electron).
 *
 * - Ícone na bandeja com menu: abrir, status, perfil, Pomodoro, Kill Switch,
 *   iniciar com o Windows, restaurar rede (emergência) e sair.
 * - Fechar a janela apenas a esconde; o app continua na bandeja.
 * - A interface (pasta ui/) é servida por app://securedeck/ e conversa com o
 *   SecureDeck Service em 127.0.0.1:8000 usando um token JWT.
 * - O serviço roda separado, com privilégio de administrador (tarefa agendada
 *   instalada por instalar-servico.bat). Em desenvolvimento, se ele não estiver
 *   rodando, o app o inicia sem privilégios.
 *
 * Argumentos:
 *   --dev     carrega a interface do servidor Vite (http://localhost:5173)
 *   --hidden  inicia só na bandeja, sem abrir a janela (inicialização com o Windows)
 */
const { app, BrowserWindow, Tray, Menu, nativeImage, shell, Notification, protocol, net, ipcMain } = require("electron");
const path = require("path");
const os = require("os");
const fs = require("fs");
const http = require("http");
const { pathToFileURL } = require("url");
const { spawn, execFile } = require("child_process");

// A interface é servida pelo protocolo próprio app://securedeck/ em vez de file://,
// porque o Chromium bloqueia scripts de módulo (type="module") carregados via file://.
protocol.registerSchemesAsPrivileged([
  { scheme: "app", privileges: { standard: true, secure: true, supportFetchAPI: true } },
]);

const IS_DEV = process.argv.includes("--dev");
const START_HIDDEN = process.argv.includes("--hidden");
const API = { host: "127.0.0.1", port: 8000 };
const ASSETS = path.join(__dirname, "assets");
// Ícone da janela num arquivo de verdade (fora do app.asar), o mesmo usado pelos atalhos do instalador
const WINDOW_ICON = app.isPackaged ? path.join(process.resourcesPath, "SecureDeck.ico") : path.join(ASSETS, "icon.ico");
const PROJECT_ROOT = app.isPackaged ? path.dirname(process.execPath) : path.join(__dirname, "..");
const DATA_DIR = path.join(process.env.PROGRAMDATA || "C:\\ProgramData", "SecureDeck");
const PROFILES = ["HOME", "PUBLIC", "FOCUS", "LOCKDOWN"];

let win = null;
let tray = null;
let quitting = false;
let serviceProc = null;
let hideNoticeShown = false;
let shownOnce = false;

// Visual "estilo macOS": material acrílico (translúcido) do Windows 11 22H2+ (build 22621)
const WIN_BUILD = Number((os.release().split(".")[2] || "0"));
// Desligado por padrão: em alguns PCs (efeitos de transparência desativados, drivers) a janela
// acrílica fica cinza e sem conteúdo. Ative com SECUREDECK_ACRYLIC=1 para experimentar.
const ACRYLIC = process.env.SECUREDECK_ACRYLIC === "1" && process.platform === "win32" && WIN_BUILD >= 22621;
let state = { online: false, profile: "HOME", kill: false, focus: false, protected: false };
let token = null;
let tokenExp = 0;

// Apenas uma instância: abrir o atalho de novo só traz a janela para frente
if (!app.requestSingleInstanceLock()) {
  app.quit();
} else if (process.argv.includes("--quit")) {
  app.quit(); // pedido de encerramento sem nenhuma instância aberta: nada a fazer
} else {
  // Uma segunda execução (iniciar.bat / reiniciar-app.bat) controla a instância já aberta:
  //   --quit   encerra o app (usado para reiniciar depois de uma atualização)
  //   --reload recarrega a interface
  app.on("second-instance", (_e, argv) => {
    if (argv.includes("--quit")) {
      quitting = true;
      app.quit();
    } else if (argv.includes("--reload") && win) {
      win.webContents.reloadIgnoringCache();
      showWindow();
    } else {
      showWindow();
    }
  });
}

// Identificador do app no Windows (agrupa a janela na barra de tarefas e define o ícone mostrado).
// A versão de desenvolvimento (electron.exe) usa outro, para o Windows não associar o ícone do
// Electron ao SecureDeck instalado.
app.setAppUserModelId(app.isPackaged ? "br.unip.securedeck" : "br.unip.securedeck.dev");

// ---------------------------------------------------------------------------
// Comunicação com o serviço (processo principal)
function readApiKey() {
  try {
    return fs.readFileSync(path.join(DATA_DIR, "api.key"), "utf8").trim() || null;
  } catch {
    return null;
  }
}

function request(method, urlPath, body, auth) {
  return new Promise((resolve) => {
    const data = body ? JSON.stringify(body) : null;
    const req = http.request(
      {
        ...API,
        method,
        path: urlPath,
        timeout: 4000,
        headers: {
          ...(data ? { "content-type": "application/json", "content-length": Buffer.byteLength(data) } : {}),
          ...(auth ? { authorization: `Bearer ${auth}` } : {}),
        },
      },
      (res) => {
        let buf = "";
        res.on("data", (c) => (buf += c));
        res.on("end", () => {
          let json = null;
          try {
            json = JSON.parse(buf);
          } catch {
            /* vazio */
          }
          resolve({ status: res.statusCode, json });
        });
      },
    );
    req.on("error", () => resolve({ status: 0, json: null }));
    req.on("timeout", () => {
      req.destroy();
      resolve({ status: 0, json: null });
    });
    if (data) req.write(data);
    req.end();
  });
}

async function apiCall(method, urlPath, body) {
  if (!token || Date.now() > tokenExp - 60000) {
    const key = readApiKey();
    if (!key) return { status: 0, json: null };
    const r = await request("POST", "/auth/token", { api_key: key });
    if (r.status !== 200) return r;
    token = r.json.access_token;
    tokenExp = r.json.expires_at * 1000;
  }
  const r = await request(method, urlPath, body, token);
  if (r.status === 401) token = null;
  return r;
}

// ---------------------------------------------------------------------------
// Janela principal
function uiDir() {
  const packaged = path.join(process.resourcesPath || "", "ui");
  if (app.isPackaged && fs.existsSync(packaged)) return packaged;
  return path.join(__dirname, "..", "ui", "dist");
}

function registerAppProtocol() {
  const root = path.resolve(uiDir());
  protocol.handle("app", (req) => {
    const { pathname } = new URL(req.url);
    const rel = decodeURIComponent(pathname).replace(/^\/+/, "") || "index.html";
    const file = path.resolve(root, rel);
    // Impede acesso a arquivos fora da pasta da interface (ex.: app://securedeck/../../)
    if (file !== root && !file.startsWith(root + path.sep)) {
      return new Response("Forbidden", { status: 403 });
    }
    return net.fetch(pathToFileURL(file).toString());
  });
}

// A janela é um Chromium completo (~150-250 MB). Fechada (na bandeja), ela é destruída depois de
// um minuto e recriada ao abrir de novo: a proteção continua no serviço e o PC fica com a memória livre.
const RELEASE_AFTER_MS = 60_000;
let releaseTimer = null;

function createWindow(showWhenReady = true) {
  win = new BrowserWindow({
    width: 1360,
    height: 860,
    minWidth: 1180,
    minHeight: 720,
    show: false,
    backgroundColor: ACRYLIC ? "#00000000" : "#0D1117",
    ...(ACRYLIC ? { backgroundMaterial: "acrylic" } : {}),
    title: "SecureDeck",
    icon: WINDOW_ICON,
    // Sem barra de título nativa: os botões de janela são os "semáforos" (estilo macOS) da interface
    titleBarStyle: "hidden",
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  win.loadURL(IS_DEV ? "http://localhost:5173" : "app://securedeck/index.html");

  win.once("ready-to-show", () => {
    if (showWhenReady) showWindow();
  });
  win.on("closed", () => {
    win = null;
  });

  const sendState = () =>
    win && !win.isDestroyed() &&
    win.webContents.send("securedeck:window-state", { maximized: win.isMaximized(), focused: win.isFocused() });
  for (const ev of ["maximize", "unmaximize", "focus", "blur", "restore"]) win.on(ev, sendState);

  // Fechar = esconder na bandeja
  win.on("close", (e) => {
    if (quitting) return;
    e.preventDefault();
    win.hide();
    clearTimeout(releaseTimer);
    releaseTimer = setTimeout(() => {
      if (win && !win.isDestroyed() && !win.isVisible()) {
        win.destroy();
        win = null;
      }
    }, RELEASE_AFTER_MS);
    if (!hideNoticeShown && Notification.isSupported()) {
      hideNoticeShown = true;
      new Notification({
        title: "SecureDeck continua ativo",
        body: "A proteção segue rodando na bandeja do sistema. Clique no ícone para abrir.",
        icon: path.join(ASSETS, "icon.png"),
      }).show();
    }
  });

  // Links externos abrem no navegador padrão; a janela nunca navega para fora do app
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith("https://")) shell.openExternal(url);
    return { action: "deny" };
  });
  // F5 / Ctrl+R recarregam a interface (útil depois de atualizar o build da UI)
  win.webContents.on("before-input-event", (e, input) => {
    if (input.type !== "keyDown") return;
    if (input.control && input.key.toLowerCase() === "q") {
      e.preventDefault();
      quitting = true;
      app.quit();
      return;
    }
    if (input.key === "F5" || (input.control && input.key.toLowerCase() === "r")) {
      e.preventDefault();
      win.webContents.reloadIgnoringCache();
    }
  });
  // Se a interface falhar ao carregar (ex.: build sendo regenerado), tenta de novo
  win.webContents.on("did-fail-load", (_e, code, _desc, _url, isMainFrame) => {
    if (isMainFrame && code !== -3) setTimeout(() => win && win.webContents.reloadIgnoringCache(), 1500);
  });
  win.webContents.on("will-navigate", (e, url) => {
    if (!url.startsWith("app://securedeck/") && !url.startsWith("http://localhost:5173")) e.preventDefault();
  });
}

function showWindow() {
  clearTimeout(releaseTimer);
  if (!win || win.isDestroyed()) {
    createWindow(true); // mostra assim que a interface terminar de carregar
    return;
  }
  if (win.isMinimized()) win.restore();
  if (!shownOnce) {
    win.maximize(); // abre em tela cheia (maximizada) na primeira vez
    shownOnce = true;
  }
  win.show();
  // O Windows impede que um app "roube" o foco; trazer a janela por cima por um instante resolve
  win.setAlwaysOnTop(true);
  win.focus();
  win.moveTop();
  win.setAlwaysOnTop(false);
  app.focus({ steal: true });
}

// ---------------------------------------------------------------------------
// Restauração de emergência (pede elevação via UAC)
function restoreNetwork() {
  return new Promise((resolve) => {
    // instalado: resources\scripts\servico.ps1 -Action restore; desenvolvimento: restaurar-rede.bat
    const installed = path.join(process.resourcesPath || "", "scripts", "servico.ps1");
    let file;
    let args;
    if (app.isPackaged && fs.existsSync(installed)) {
      file = "powershell.exe";
      args = `-NoProfile -ExecutionPolicy Bypass -File "${installed}" -Action restore`;
    } else {
      file = path.join(PROJECT_ROOT, "restaurar-rede.bat");
      if (!fs.existsSync(file)) return resolve(false);
      args = "";
    }
    const q = (v) => `'${v.replace(/'/g, "''")}'`;
    const cmd = `Start-Process -FilePath ${q(file)}${args ? ` -ArgumentList ${q(args)}` : ""} -Verb RunAs -Wait`;
    execFile("powershell.exe", ["-NoProfile", "-Command", cmd], { windowsHide: true }, (err) => resolve(!err));
  });
}

// ---------------------------------------------------------------------------
// Bandeja
const LOGIN_ARGS = app.isPackaged ? ["--hidden"] : [app.getAppPath(), "--hidden"];

function trayImage(online) {
  return nativeImage.createFromPath(path.join(ASSETS, online ? "tray-on.png" : "tray-off.png"));
}

async function act(method, urlPath, body) {
  await apiCall(method, urlPath, body);
  await refreshState();
}

function buildTrayMenu() {
  const startup = app.getLoginItemSettings({ args: LOGIN_ARGS }).openAtLogin;
  const s = state;
  const statusLabel = !s.online
    ? "○ Serviço offline — proteção desligada"
    : s.kill
      ? "⛔ Kill Switch ativo — rede bloqueada"
      : s.protected
        ? `● Proteção ativa — perfil ${s.profile}`
        : `◐ Serviço online — DNS do Windows não protegido`;
  return Menu.buildFromTemplate([
    { label: "Abrir SecureDeck", click: showWindow },
    { type: "separator" },
    { label: statusLabel, enabled: false },
    { type: "separator" },
    {
      label: "Perfil de segurança",
      enabled: s.online,
      submenu: PROFILES.map((p) => ({
        label: p,
        type: "radio",
        checked: s.profile === p,
        click: () => act("POST", "/firewall/profile", { profile: p }),
      })),
    },
    {
      label: s.focus ? "Parar Focus Mode" : "Iniciar Focus Mode (Pomodoro)",
      enabled: s.online,
      click: () => act("POST", s.focus ? "/focus/stop" : "/focus/start"),
    },
    {
      label: "Kill Switch (bloquear toda a rede)",
      type: "checkbox",
      checked: s.kill,
      enabled: s.online,
      click: (item) => act("POST", item.checked ? "/firewall/killswitch/enable" : "/firewall/killswitch/disable"),
    },
    { type: "separator" },
    {
      label: "Iniciar com o Windows",
      type: "checkbox",
      checked: startup,
      click: (item) => setStartup(item.checked),
    },
    { label: "Restaurar rede (emergência)…", click: () => restoreNetwork() },
    { type: "separator" },
    {
      label: "Sair",
      click: () => {
        quitting = true;
        app.quit();
      },
    },
  ]);
}

function createTray() {
  tray = new Tray(trayImage(false));
  tray.setToolTip("SecureDeck — conectando…");
  tray.setContextMenu(buildTrayMenu());
  tray.on("click", showWindow);
  tray.on("double-click", showWindow);
}

async function refreshState() {
  const r = await apiCall("GET", "/status");
  const prev = JSON.stringify(state);
  if (r.status === 200 && r.json) {
    const q = await apiCall("GET", "/quick");
    state = {
      online: true,
      profile: r.json.profile,
      kill: !!r.json.kill_switch,
      focus: !!q.json?.focus,
      protected: !!r.json.dns?.system?.applied,
    };
  } else {
    state = { ...state, online: false };
  }
  if (tray && JSON.stringify(state) !== prev) {
    tray.setImage(trayImage(state.online && !state.kill));
    tray.setToolTip(
      !state.online ? "SecureDeck — serviço offline" : state.kill ? "SecureDeck — KILL SWITCH ATIVO" : `SecureDeck — perfil ${state.profile}`,
    );
    tray.setContextMenu(buildTrayMenu());
  }
}

// ---------------------------------------------------------------------------
// SecureDeck Service (modo desenvolvimento)
function serviceTaskInstalled() {
  return new Promise((resolve) => {
    execFile("schtasks.exe", ["/Query", "/TN", "SecureDeck Service"], { windowsHide: true }, (err) => resolve(!err));
  });
}

async function ensureServiceDev() {
  if (app.isPackaged) return;
  const health = await request("GET", "/health");
  if (health.status === 200) return;
  // Com o serviço instalado (tarefa SYSTEM), o próprio Windows o reinicia. Subir uma cópia sem
  // privilégios aqui ocuparia as portas 8000/53 e impediria o serviço de verdade de iniciar.
  if (await serviceTaskInstalled()) return;
  const serviceDir = path.join(__dirname, "..", "service");
  const venvPython = path.join(serviceDir, ".venv", "Scripts", "python.exe");
  const python = fs.existsSync(venvPython) ? venvPython : "python";
  serviceProc = spawn(python, ["run.py"], { cwd: serviceDir, windowsHide: true, stdio: "ignore" });
  serviceProc.on("error", (err) => console.error("[securedeck] falha ao iniciar o serviço:", err.message));
  serviceProc.on("exit", () => (serviceProc = null));
}

async function watchService() {
  await refreshState();
  setTimeout(watchService, 4000);
}

// ---------------------------------------------------------------------------
ipcMain.handle("securedeck:get-api-key", () => readApiKey());
ipcMain.on("securedeck:acrylic", (e) => (e.returnValue = ACRYLIC));
ipcMain.on("securedeck:window", (_e, action) => {
  if (!win) return;
  if (action === "minimize") win.minimize();
  else if (action === "maximize") (win.isMaximized() ? win.unmaximize() : win.maximize());
  else if (action === "close") win.close();
});
ipcMain.handle("securedeck:window-state", () => ({
  maximized: !!win && win.isMaximized(),
  focused: !!win && win.isFocused(),
}));
ipcMain.handle("securedeck:restore-network", () => restoreNetwork());
ipcMain.handle("securedeck:open-external", (_e, url) => {
  if (typeof url === "string" && url.startsWith("https://")) shell.openExternal(url);
});

// "Iniciar com o Windows": ligado por padrão. A escolha do usuário fica salva em startup-pref
// ("on"/"off") e é reaplicada a cada abertura — assim a entrada de inicialização se recompõe
// sozinha se for removida (ex.: atualização do instalador, limpeza de inicialização).
const STARTUP_PREF = () => path.join(app.getPath("userData"), app.isPackaged ? "startup-pref-app" : "startup-pref");

function startupWanted() {
  try {
    return fs.readFileSync(STARTUP_PREF(), "utf8").trim() !== "off";
  } catch {
    return true;
  }
}

function setStartup(on) {
  try {
    app.setLoginItemSettings({ openAtLogin: on, args: LOGIN_ARGS });
    fs.mkdirSync(path.dirname(STARTUP_PREF()), { recursive: true });
    fs.writeFileSync(STARTUP_PREF(), on ? "on" : "off");
  } catch (e) {
    console.error("startup config:", e);
  }
}

function ensureStartup() {
  const wanted = startupWanted();
  if (app.getLoginItemSettings({ args: LOGIN_ARGS }).openAtLogin !== wanted) setStartup(wanted);
}

app.whenReady().then(async () => {
  Menu.setApplicationMenu(null);
  ensureStartup();
  registerAppProtocol();
  createTray();
  // Iniciado com o Windows (--hidden): só a bandeja; a janela é criada quando o usuário abrir
  if (!START_HIDDEN) createWindow(true);
  await ensureServiceDev();
  watchService();
});

// Mantém o app vivo na bandeja mesmo sem janelas
app.on("window-all-closed", () => {});

app.on("before-quit", () => {
  quitting = true;
  if (serviceProc) serviceProc.kill();
});
