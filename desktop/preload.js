/**
 * Ponte segura entre a interface (sandbox) e o processo principal do Electron.
 * Expõe só o necessário; a interface não tem acesso ao Node nem ao disco.
 */
const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("securedeck", {
  getApiKey: () => ipcRenderer.invoke("securedeck:get-api-key"),
  restoreNetwork: () => ipcRenderer.invoke("securedeck:restore-network"),
  openExternal: (url) => ipcRenderer.invoke("securedeck:open-external", url),
  acrylic: ipcRenderer.sendSync("securedeck:acrylic") === true,
  windowControl: (action) => ipcRenderer.send("securedeck:window", action),
  windowState: () => ipcRenderer.invoke("securedeck:window-state"),
  onWindowState: (cb) => {
    const fn = (_e, st) => cb(st);
    ipcRenderer.on("securedeck:window-state", fn);
    return () => ipcRenderer.removeListener("securedeck:window-state", fn);
  },
});
